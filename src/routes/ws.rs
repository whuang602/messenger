use std::collections::HashSet;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::{ClientWsMessage, ServerWsMessage, User, utc_now_micros};
use crate::routes::{AppState, SendMessageInput, extract_bearer_token};

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub token: Option<String>,
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let token = query
        .token
        .or_else(|| extract_bearer_token(&headers))
        .ok_or_else(|| AppError::Unauthorized("missing auth token".into()))?;

    let user = state.authenticate_token(&token).await?;

    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, user)))
}

async fn handle_socket(socket: WebSocket, state: AppState, user: User) {
    let user_id = user.id;
    let (conn_id, mut rx) = state.hub.register(user_id);

    tracing::info!(user_id = %user_id, username = %user.username, conn_id, "websocket connected");

    let (mut ws_sender, mut ws_receiver) = socket.split();

    // 1. Send initial Connected frame.
    if send_frame(&mut ws_sender, &ServerWsMessage::Connected { user: user.clone() })
        .await
        .is_err()
    {
        state.hub.unregister(user_id, conn_id);
        return;
    }

    // 2. Deliver any pending undelivered messages stored while the user was offline.
    let mut already_delivered = HashSet::<Uuid>::new();
    match state.store.list_undelivered_messages(user_id).await {
        Ok(pending) => {
            for mut msg in pending {
                let delivered_at = utc_now_micros();
                if let Ok(Some(updated)) = state
                    .store
                    .mark_message_delivered(msg.id, delivered_at)
                    .await
                {
                    msg = updated;
                } else {
                    msg.delivered_at = Some(delivered_at);
                }

                if send_frame(&mut ws_sender, &ServerWsMessage::Message { message: msg.clone() })
                    .await
                    .is_err()
                {
                    state.hub.unregister(user_id, conn_id);
                    return;
                }

                already_delivered.insert(msg.id);

                if let Some(ts) = msg.delivered_at {
                    state.hub.send_to_user(
                        msg.sender_id,
                        ServerWsMessage::Delivered {
                            message_id: msg.id,
                            conversation_id: msg.conversation_id,
                            delivered_at: ts,
                        },
                    );
                }
            }
        }
        Err(err) => {
            tracing::error!(user_id = %user_id, error = %err, "failed to load undelivered messages");
        }
    }

    // 3. Dedicated outbound writer task forwarding hub messages to the WebSocket sink.
    let mut writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if let ServerWsMessage::Message { ref message } = frame
                && already_delivered.remove(&message.id)
            {
                // Already flushed during initial offline catch-up; avoid duplicate delivery.
                continue;
            }
            if send_frame(&mut ws_sender, &frame).await.is_err() {
                break;
            }
        }
    });

    // 4. Inbound reader loop handling client frames (send_message, ping).
    let reader_state = state.clone();
    let mut reader_task = tokio::spawn(async move {
        while let Some(next_msg) = ws_receiver.next().await {
            match next_msg {
                Ok(WsMessage::Text(text)) => {
                    let parsed = serde_json::from_str::<ClientWsMessage>(&text);
                    match parsed {
                        Ok(ClientWsMessage::Ping) => {
                            reader_state.hub.send_to_user(user_id, ServerWsMessage::Pong);
                        }
                        Ok(ClientWsMessage::SendMessage {
                            client_msg_id,
                            recipient_id,
                            conversation_id,
                            body,
                            content_type,
                        }) => {
                            let input = SendMessageInput {
                                recipient_id,
                                conversation_id,
                                body,
                                content_type,
                            };
                            match reader_state.send_direct_message(user_id, input).await {
                                Ok(message) => {
                                    reader_state.hub.send_to_user(
                                        user_id,
                                        ServerWsMessage::MessageAck {
                                            client_msg_id,
                                            message,
                                        },
                                    );
                                }
                                Err(err) => {
                                    reader_state.hub.send_to_user(
                                        user_id,
                                        ServerWsMessage::Error {
                                            code: err.code().to_string(),
                                            message: err.to_string(),
                                        },
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            reader_state.hub.send_to_user(
                                user_id,
                                ServerWsMessage::Error {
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
    });

    tokio::select! {
        _ = &mut writer_task => reader_task.abort(),
        _ = &mut reader_task => writer_task.abort(),
    }

    state.hub.unregister(user_id, conn_id);
    tracing::info!(user_id = %user_id, conn_id, "websocket disconnected");
}

async fn send_frame(
    sender: &mut futures_util::stream::SplitSink<WebSocket, WsMessage>,
    frame: &ServerWsMessage,
) -> Result<(), ()> {
    let json = serde_json::to_string(frame).map_err(|_| ())?;
    sender
        .send(WsMessage::Text(json.into()))
        .await
        .map_err(|_| ())
}
