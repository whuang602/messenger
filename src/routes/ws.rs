use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use time::OffsetDateTime;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use uuid::Uuid;

use crate::error::AppError;
use crate::hub::{ConnId, ConnectionHub};
use crate::models::{ClientWsMessage, ServerWsMessage, User, utc_now_micros};
use crate::tls::wait_shutdown;
use super::{AppState, SendMessageInput, extract_bearer_token};

const MAX_WS_MESSAGE_BYTES: usize = 96 * 1024;
const MAX_WS_FRAME_BYTES: usize = 96 * 1024;
const INBOUND_SEND_QUEUE_CAPACITY: usize = 32;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
pub struct WsQuery {
    pub ticket: Option<String>,
}

impl std::fmt::Debug for WsQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsQuery")
            .field("ticket", &self.ticket.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

struct UnregisterGuard {
    hub: ConnectionHub,
    user_id: Uuid,
    conn_id: ConnId,
}

impl Drop for UnregisterGuard {
    fn drop(&mut self) {
        self.hub.unregister(self.user_id, self.conn_id);
    }
}

enum PendingCommand {
    SendMessage {
        client_msg_id: Option<String>,
        input: SendMessageInput,
    },
    MarkRead {
        conversation_id: Uuid,
        seq: i64,
    },
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let (user, token_hash, absolute_expires_at, last_seen_at) =
        if let Some(raw_token) = extract_bearer_token(&headers)? {
            let (user, _session_id, token_hash, absolute_expires_at, last_seen_at) =
                state.authenticate_session(&raw_token).await?;
            (user, token_hash, absolute_expires_at, last_seen_at)
        } else if let Some(ticket) = query
            .ticket
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
        {
            state.consume_ws_ticket(&ticket).await?
        } else {
            return Err(AppError::Unauthorized(
                "missing Authorization: Bearer <token> or single-use ?ticket=".into(),
            ));
        };

    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_socket(
                socket,
                state,
                user,
                token_hash,
                absolute_expires_at,
                last_seen_at,
            )
        }))
}

async fn handle_socket(
    socket: WebSocket,
    state: AppState,
    user: User,
    session_token_hash: String,
    mut absolute_expires_at: Option<OffsetDateTime>,
    mut last_seen_at: OffsetDateTime,
) {
    let user_id = user.id;
    let (mut ws_sender, mut ws_receiver) = socket.split();

    let (conn_id, mut rx, mut hub_shutdown_rx) = match state
        .hub
        .try_register_ws_session(user_id, session_token_hash.clone())
    {
        Ok(reg) => reg,
        Err(reason) => {
            let _ = send_frame(
                &mut ws_sender,
                &ServerWsMessage::Error {
                    client_msg_id: None,
                    code: "too_many_connections".into(),
                    message: reason.into(),
                },
            )
            .await;
            close_ws_sink(&mut ws_sender).await;
            return;
        }
    };
    let _unregister_guard = UnregisterGuard {
        hub: state.hub.clone(),
        user_id,
        conn_id,
    };

    // Re-verify session existence and expiry AFTER registering in the hub so a logout
    // racing the HTTP 101 upgrade cannot leave a revoked socket open.
    let session_valid = match state.store.get_session(&session_token_hash).await {
        Ok(Some(session)) => {
            absolute_expires_at = session.expires_at;
            last_seen_at = last_seen_at.max(session.last_seen_at);
            !state.session_is_expired(&session, utc_now_micros())
        }
        Ok(None) => false,
        Err(err) => {
            tracing::warn!(
                user_id = %user_id,
                conn_id,
                error = %err,
                "failed to re-verify session after websocket upgrade"
            );
            false
        }
    };
    let Some(mut effective_expires) =
        state.session_effective_expires_at(absolute_expires_at, last_seen_at)
    else {
        let _ = send_frame(
            &mut ws_sender,
            &ServerWsMessage::Error {
                client_msg_id: None,
                code: "unauthorized".into(),
                message: "session expired or revoked".into(),
            },
        )
        .await;
        close_ws_sink(&mut ws_sender).await;
        return;
    };
    if !session_valid || effective_expires <= utc_now_micros() || *hub_shutdown_rx.borrow() {
        let _ = send_frame(
            &mut ws_sender,
            &ServerWsMessage::Error {
                client_msg_id: None,
                code: "unauthorized".into(),
                message: "session expired or revoked".into(),
            },
        )
        .await;
        close_ws_sink(&mut ws_sender).await;
        return;
    }

    tracing::info!(user_id = %user_id, username = %user.username, conn_id, "websocket connected");

    // 1. Send initial Connected frame.
    if send_frame(&mut ws_sender, &ServerWsMessage::Connected { user: user.clone() })
        .await
        .is_err()
    {
        return;
    }

    // 2. Deliver any pending undelivered messages stored while the user was offline.
    // Feed & flush frames to the socket in chunks before batch-marking delivered so
    // delivery is only persisted AFTER the bytes are written to the socket, while
    // turning N serial PG updates + N fsyncs into 1 batch UPDATE + 1 WriteBatch.
    let mut already_delivered = HashSet::<Uuid>::new();
    if *hub_shutdown_rx.borrow() || effective_expires <= utc_now_micros() {
        close_ws_sink(&mut ws_sender).await;
        return;
    }
    match state.store.list_undelivered_messages(user_id).await {
        Ok(pending) => {
            const OFFLINE_BATCH_SIZE: usize = 64;
            for chunk in pending.chunks(OFFLINE_BATCH_SIZE) {
                let now = utc_now_micros();
                if *hub_shutdown_rx.borrow() || effective_expires <= now {
                    close_ws_sink(&mut ws_sender).await;
                    return;
                }
                let remaining_ttl =
                    Duration::try_from(effective_expires - now).unwrap_or(Duration::ZERO);
                let batch_deadline =
                    tokio::time::Instant::now() + WS_WRITE_TIMEOUT.min(remaining_ttl);

                let mut serialized = Vec::with_capacity(chunk.len());
                let mut sent_ids = Vec::with_capacity(chunk.len());
                for msg in chunk {
                    let json = match serde_json::to_string(&ServerWsMessage::Message {
                        message: msg.clone(),
                    }) {
                        Ok(j) => j,
                        Err(err) => {
                            tracing::error!(error = %err, "failed to serialize offline websocket frame");
                            return;
                        }
                    };
                    serialized.push(json);
                    sent_ids.push(msg.id);
                }

                let write_chunk = async {
                    for json in serialized {
                        ws_sender.feed(WsMessage::Text(json.into())).await?;
                    }
                    ws_sender.flush().await
                };
                let write_ok = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut hub_shutdown_rx) => false,
                    res = tokio::time::timeout_at(batch_deadline, write_chunk) => {
                        matches!(res, Ok(Ok(())))
                    }
                };
                if !write_ok {
                    close_ws_sink(&mut ws_sender).await;
                    return;
                }

                for &id in &sent_ids {
                    already_delivered.insert(id);
                }
                let delivered_at = utc_now_micros();
                match state
                    .store
                    .mark_messages_delivered_batch(user_id, &sent_ids, delivered_at)
                    .await
                {
                    Ok(receipts) => {
                        for receipt in receipts {
                            state.hub.send_to_user(
                                receipt.sender_id,
                                ServerWsMessage::Delivered {
                                    message_id: receipt.message_id,
                                    conversation_id: receipt.conversation_id,
                                    delivered_at: receipt.delivered_at,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            user_id = %user_id,
                            count = sent_ids.len(),
                            error = %err,
                            "failed to persist batch delivered_at after offline catch-up send"
                        );
                    }
                }
            }
        }
        Err(err) => {
            tracing::error!(user_id = %user_id, error = %err, "failed to load undelivered messages");
        }
    }

    let start = Instant::now();
    let last_seen_ms = Arc::new(AtomicU64::new(0));
    let (local_shutdown_tx, local_shutdown_rx) = watch::channel(false);
    let (expires_tx, expires_rx) = watch::channel(effective_expires);

    // 3. Sequential per-connection command worker so disconnecting mid-send never aborts
    // an in-flight Postgres + db-engine write, while keeping message & read-cursor ordering
    // intact, honoring session revocation/expiry, and keeping the reader responsive to Ping/Pong/Close.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<PendingCommand>(INBOUND_SEND_QUEUE_CAPACITY);
    let worker_state = state.clone();
    let mut worker_hub_shutdown = hub_shutdown_rx.clone();
    let worker_token_hash = session_token_hash;
    tokio::spawn(async move {
        loop {
            let cmd = tokio::select! {
                biased;
                _ = wait_shutdown(&mut worker_hub_shutdown) => break,
                maybe_cmd = cmd_rx.recv() => match maybe_cmd {
                    Some(c) => c,
                    None => break,
                },
            };
            let now = utc_now_micros();
            if *worker_hub_shutdown.borrow() || effective_expires <= now {
                break;
            }
            // Touch active WebSocket-only sessions on user-initiated SendMessage / MarkRead
            // frames (never on Ping / Pong heartbeats) and advance the live expiry deadline.
            if let Some(new_last_seen) = worker_state
                .maybe_touch_session(user_id, &worker_token_hash, last_seen_at, now)
                .await
            {
                last_seen_at = new_last_seen;
                if let Some(new_effective) = worker_state
                    .session_effective_expires_at(absolute_expires_at, last_seen_at)
                {
                    effective_expires = new_effective;
                    let _ = expires_tx.send(effective_expires);
                }
            }
            match cmd {
                PendingCommand::SendMessage {
                    client_msg_id,
                    input,
                } => match worker_state
                    .send_direct_message_from_conn(user_id, Some(conn_id), input)
                    .await
                {
                    Ok(message) => {
                        worker_state.hub.send_to_conn(
                            user_id,
                            conn_id,
                            ServerWsMessage::MessageAck {
                                client_msg_id,
                                message,
                            },
                        );
                    }
                    Err(err) => {
                        if let AppError::Internal(ref detail) = err {
                            tracing::error!(
                                user_id = %user_id,
                                conn_id,
                                detail = %detail,
                                "websocket send_message internal error"
                            );
                        }
                        let code = match err {
                            AppError::TooManyRequests(_) => "rate_limited",
                            _ => err.code(),
                        };
                        worker_state.hub.send_to_conn(
                            user_id,
                            conn_id,
                            ServerWsMessage::Error {
                                client_msg_id,
                                code: code.to_string(),
                                message: err.client_message(),
                            },
                        );
                    }
                },
                PendingCommand::MarkRead {
                    conversation_id,
                    seq,
                } => {
                    if let Err(err) = worker_state
                        .mark_conversation_read(user_id, conversation_id, seq)
                        .await
                    {
                        if let AppError::Internal(ref detail) = err {
                            tracing::error!(
                                user_id = %user_id,
                                conn_id,
                                detail = %detail,
                                "websocket mark_read internal error"
                            );
                        }
                        worker_state.hub.send_to_conn(
                            user_id,
                            conn_id,
                            ServerWsMessage::Error {
                                client_msg_id: None,
                                code: err.code().to_string(),
                                message: err.client_message(),
                            },
                        );
                    }
                }
            }
        }
    });

    // 4. Dedicated outbound writer task forwarding hub messages and sending heartbeats.
    let mut writer_local_shutdown = local_shutdown_rx.clone();
    let mut writer_hub_shutdown = hub_shutdown_rx.clone();
    let writer_last_seen = Arc::clone(&last_seen_ms);
    let writer_shutdown_tx = local_shutdown_tx.clone();
    let writer_expires_rx = expires_rx.clone();
    let writer_task = tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        heartbeat.tick().await; // consume immediate first tick
        let mut cleared_dedup = false;

        const MAX_COALESCED_FRAMES: usize = 32;
        let mut batch: Vec<crate::hub::EncodedWsFrame> = Vec::with_capacity(MAX_COALESCED_FRAMES);

        loop {
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut writer_hub_shutdown) => {
                    break;
                }
                _ = wait_shutdown(&mut writer_local_shutdown) => {
                    // Drain already-queued frames (e.g. acks/errors) under one shared deadline,
                    // aborting immediately if the session is revoked or the server shuts down.
                    let drain_deadline = tokio::time::Instant::now() + WS_WRITE_TIMEOUT;
                    batch.clear();
                    while !*writer_hub_shutdown.borrow()
                        && *writer_expires_rx.borrow() > utc_now_micros()
                    {
                        let Ok(frame) = rx.try_recv() else {
                            break;
                        };
                        if frame.message_id.is_some_and(|id| already_delivered.remove(&id)) {
                            continue;
                        }
                        batch.push(frame);
                        if batch.len() >= MAX_COALESCED_FRAMES
                            && send_encoded_batch_until(
                                &mut ws_sender,
                                &mut batch,
                                &mut writer_hub_shutdown,
                                drain_deadline,
                            )
                            .await
                            .is_err()
                        {
                            batch.clear();
                            break;
                        }
                    }
                    if !batch.is_empty()
                        && !*writer_hub_shutdown.borrow()
                        && *writer_expires_rx.borrow() > utc_now_micros()
                    {
                        let _ = send_encoded_batch_until(
                            &mut ws_sender,
                            &mut batch,
                            &mut writer_hub_shutdown,
                            drain_deadline,
                        )
                        .await;
                    }
                    break;
                }
                maybe_frame = rx.recv() => {
                    match maybe_frame {
                        Some(first) => {
                            let now = utc_now_micros();
                            let exp = *writer_expires_rx.borrow();
                            if exp <= now {
                                tracing::info!(user_id = %user_id, conn_id, "closing websocket after session expiry");
                                break;
                            }
                            let remaining_ttl =
                                Duration::try_from(exp - now).unwrap_or(Duration::ZERO);
                            let deadline =
                                tokio::time::Instant::now() + WS_WRITE_TIMEOUT.min(remaining_ttl);
                            batch.clear();
                            if !first.message_id.is_some_and(|id| already_delivered.remove(&id)) {
                                batch.push(first);
                            }
                            while batch.len() < MAX_COALESCED_FRAMES {
                                match rx.try_recv() {
                                    Ok(next) => {
                                        if !next.message_id.is_some_and(|id| already_delivered.remove(&id)) {
                                            batch.push(next);
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            if batch.is_empty() {
                                continue;
                            }
                            if send_encoded_batch_until(
                                &mut ws_sender,
                                &mut batch,
                                &mut writer_hub_shutdown,
                                deadline,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = heartbeat.tick() => {
                    if !cleared_dedup {
                        already_delivered.clear();
                        cleared_dedup = true;
                    }
                    let now = utc_now_micros();
                    let exp = *writer_expires_rx.borrow();
                    if exp <= now {
                        tracing::info!(user_id = %user_id, conn_id, "closing websocket after session expiry");
                        break;
                    }
                    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let last_ms = writer_last_seen.load(Ordering::Relaxed);
                    if elapsed_ms.saturating_sub(last_ms) > u64::try_from(HEARTBEAT_TIMEOUT.as_millis()).unwrap_or(u64::MAX) {
                        tracing::warn!(user_id = %user_id, conn_id, "websocket heartbeat timeout");
                        break;
                    }
                    let remaining_ttl =
                        Duration::try_from(exp - now).unwrap_or(Duration::ZERO);
                    let ping_deadline =
                        tokio::time::Instant::now() + WS_WRITE_TIMEOUT.min(remaining_ttl);
                    let ping_ok = tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut writer_hub_shutdown) => false,
                        res = tokio::time::timeout_at(
                            ping_deadline,
                            ws_sender.send(WsMessage::Ping(Vec::new().into())),
                        ) => matches!(res, Ok(Ok(()))),
                    };
                    if !ping_ok {
                        break;
                    }
                }
            }
        }

        close_ws_sink(&mut ws_sender).await;
        let _ = writer_shutdown_tx.send(true);
    });

    // 5. Inbound reader loop handling client frames (send_message, mark_read, ping, pong, close).
    let reader_state = state.clone();
    let mut reader_local_shutdown = local_shutdown_rx;
    let mut reader_hub_shutdown = hub_shutdown_rx;
    let reader_last_seen = Arc::clone(&last_seen_ms);
    let reader_shutdown_tx = local_shutdown_tx;
    let reader_expires_rx = expires_rx;
    let reader_task = tokio::spawn(async move {
        loop {
            let next_msg = tokio::select! {
                biased;
                _ = wait_shutdown(&mut reader_hub_shutdown) => break,
                _ = wait_shutdown(&mut reader_local_shutdown) => break,
                msg = ws_receiver.next() => match msg {
                    Some(m) => m,
                    None => break,
                },
            };

            if *reader_expires_rx.borrow() <= utc_now_micros() {
                tracing::info!(user_id = %user_id, conn_id, "closing websocket reader after session expiry");
                break;
            }

            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            reader_last_seen.store(elapsed_ms, Ordering::Relaxed);

            match next_msg {
                Ok(WsMessage::Text(text)) => {
                    let parsed = serde_json::from_str::<ClientWsMessage>(&text);
                    match parsed {
                        Ok(ClientWsMessage::Ping) => {
                            reader_state
                                .hub
                                .send_to_conn(user_id, conn_id, ServerWsMessage::Pong);
                        }
                        Ok(ClientWsMessage::SendMessage {
                            client_msg_id,
                            recipient_id,
                            conversation_id,
                            body,
                            content_type,
                            attachment_id,
                        }) => {
                            let input = SendMessageInput {
                                recipient_id,
                                conversation_id,
                                body,
                                content_type,
                                client_msg_id: client_msg_id.clone(),
                                attachment_id,
                            };
                            if let Err(err) = cmd_tx.try_send(PendingCommand::SendMessage {
                                client_msg_id: client_msg_id.clone(),
                                input,
                            }) {
                                let (code, message) = match err {
                                    mpsc::error::TrySendError::Full(_) => {
                                        ("rate_limited", "too many pending messages")
                                    }
                                    mpsc::error::TrySendError::Closed(_) => {
                                        ("connection_closing", "connection is closing")
                                    }
                                };
                                reader_state.hub.send_to_conn(
                                    user_id,
                                    conn_id,
                                    ServerWsMessage::Error {
                                        client_msg_id,
                                        code: code.into(),
                                        message: message.into(),
                                    },
                                );
                            }
                        }
                        Ok(ClientWsMessage::MarkRead {
                            conversation_id,
                            seq,
                        }) => {
                            if let Err(err) = cmd_tx.try_send(PendingCommand::MarkRead {
                                conversation_id,
                                seq,
                            }) {
                                let (code, message) = match err {
                                    mpsc::error::TrySendError::Full(_) => {
                                        ("rate_limited", "too many pending commands")
                                    }
                                    mpsc::error::TrySendError::Closed(_) => {
                                        ("connection_closing", "connection is closing")
                                    }
                                };
                                reader_state.hub.send_to_conn(
                                    user_id,
                                    conn_id,
                                    ServerWsMessage::Error {
                                        client_msg_id: None,
                                        code: code.into(),
                                        message: message.into(),
                                    },
                                );
                            }
                        }
                        Err(err) => {
                            reader_state.hub.send_to_conn(
                                user_id,
                                conn_id,
                                ServerWsMessage::Error {
                                    client_msg_id: None,
                                    code: "invalid_frame".into(),
                                    message: format!("invalid JSON frame: {err}"),
                                },
                            );
                        }
                    }
                }
                Ok(WsMessage::Ping(_)) | Ok(WsMessage::Pong(_)) | Ok(WsMessage::Binary(_)) => {}
                Ok(WsMessage::Close(_)) | Err(_) => break,
            }
        }

        drop(cmd_tx);
        let _ = reader_shutdown_tx.send(true);
    });

    let _ = tokio::join!(reader_task, writer_task);
    tracing::info!(user_id = %user_id, conn_id, "websocket disconnected");
}

async fn close_ws_sink(sender: &mut futures_util::stream::SplitSink<WebSocket, WsMessage>) {
    let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, sender.send(WsMessage::Close(None))).await;
    let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, sender.close()).await;
}

async fn send_frame(
    sender: &mut futures_util::stream::SplitSink<WebSocket, WsMessage>,
    frame: &ServerWsMessage,
) -> Result<(), ()> {
    let json = serde_json::to_string(frame).map_err(|err| {
        tracing::error!(error = %err, "failed to serialize websocket frame");
    })?;
    match tokio::time::timeout(WS_WRITE_TIMEOUT, sender.send(WsMessage::Text(json.into()))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "failed to write websocket frame");
            Err(())
        }
        Err(_) => {
            tracing::debug!("timed out writing websocket frame");
            Err(())
        }
    }
}

async fn send_encoded_batch_until(
    sender: &mut futures_util::stream::SplitSink<WebSocket, WsMessage>,
    batch: &mut Vec<crate::hub::EncodedWsFrame>,
    hub_shutdown: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> Result<(), ()> {
    if *hub_shutdown.borrow() {
        return Err(());
    }
    let write_fut = async {
        if batch.len() == 1 {
            let frame = batch.pop().expect("len == 1");
            sender.send(WsMessage::Text(frame.text)).await
        } else {
            for frame in batch.drain(..) {
                sender.feed(WsMessage::Text(frame.text)).await?;
            }
            sender.flush().await
        }
    };
    tokio::select! {
        biased;
        _ = wait_shutdown(hub_shutdown) => Err(()),
        res = tokio::time::timeout_at(deadline, write_fut) => match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "failed to write websocket batch");
                Err(())
            }
            Err(_) => {
                tracing::debug!("timed out writing websocket batch");
                Err(())
            }
        },
    }
}
