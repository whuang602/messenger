use std::io::{self, Write};

use futures_util::SinkExt;
use serde_json::json;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::cli::client::ApiClient;
use crate::cli::format::{format_history_for, format_message_line_for, sanitize_terminal_text};
use crate::cli::session::SavedSession;
use crate::cli::{CliFailure, DEFAULT_HISTORY_LIMIT, print_json_line};
use crate::models::ClientWsMessage;

use super::chat::{ChatSessionState, update_seq_bounds};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BoundedLine {
    Line(String),
    TooLong,
    Eof,
}

/// Cancellation-safe bounded `\n`-delimited line reader for use inside `tokio::select!`.
///
/// Accumulates partial chunks and overflow state on `self` across polls so that
/// cancelling `next_line()` when another `select!` branch fires never loses
/// buffered bytes or resets overflow tracking for an oversized line.
pub(super) struct BoundedLineReader<R> {
    reader: R,
    max_bytes: usize,
    buf: Vec<u8>,
    overflow: bool,
}

impl<R: AsyncBufRead + Unpin> BoundedLineReader<R> {
    pub(super) fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            reader,
            max_bytes,
            buf: Vec::new(),
            overflow: false,
        }
    }

    pub(super) async fn next_line(&mut self) -> io::Result<BoundedLine> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                if self.overflow {
                    self.overflow = false;
                    self.buf.clear();
                    return Ok(BoundedLine::TooLong);
                }
                if self.buf.is_empty() {
                    return Ok(BoundedLine::Eof);
                }
                let bytes = std::mem::take(&mut self.buf);
                let text = String::from_utf8(bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(BoundedLine::Line(text));
            }

            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                if !self.overflow {
                    if self.buf.len().saturating_add(nl_pos) > self.max_bytes {
                        self.overflow = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(&available[..nl_pos]);
                    }
                }
                self.reader.consume(nl_pos + 1);
                if self.overflow {
                    self.overflow = false;
                    self.buf.clear();
                    return Ok(BoundedLine::TooLong);
                }
                let bytes = std::mem::take(&mut self.buf);
                let text = String::from_utf8(bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(BoundedLine::Line(text));
            } else {
                let chunk_len = available.len();
                if !self.overflow {
                    if self.buf.len().saturating_add(chunk_len) > self.max_bytes {
                        self.overflow = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(available);
                    }
                }
                self.reader.consume(chunk_len);
            }
        }
    }
}

pub(super) enum SlashOutcome {
    Continue,
    Quit,
}

pub(super) async fn handle_slash_command<S>(
    cmd_line: &str,
    api: &ApiClient,
    saved: &SavedSession,
    state: &mut ChatSessionState,
    ws_sink: &mut S,
) -> Result<SlashOutcome, CliFailure>
where
    S: futures_util::Sink<WsMessage> + Unpin,
    S::Error: std::fmt::Display,
{
    let mut parts = cmd_line.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "/quit" | "/exit" | "/q" => Ok(SlashOutcome::Quit),
        "/help" => {
            if !state.json_output {
                println!("Commands: /history [N], /sync, /ping, /quit");
                let _ = io::stdout().flush();
            }
            Ok(SlashOutcome::Continue)
        }
        "/ping" => {
            let encoded = serde_json::to_string(&ClientWsMessage::Ping)
                .map_err(|err| CliFailure::error(err.to_string()))?;
            ws_sink
                .send(WsMessage::Text(encoded.into()))
                .await
                .map_err(|err| CliFailure::error(format!("failed to send ping: {err}")))?;
            Ok(SlashOutcome::Continue)
        }
        "/history" => {
            let limit = parts
                .next()
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(20);
            let before = state.oldest_seq.unwrap_or(i64::MAX);
            let page = api
                .list_messages(&saved.token, state.conv_id, Some(limit), Some(before), None)
                .await?;
            if let Some(first) = page.messages.first() {
                state.oldest_seq = Some(state.oldest_seq.map_or(first.seq, |cur| cur.min(first.seq)));
            }
            if let Some(last) = page.messages.last() {
                state.newest_seq = state.newest_seq.max(last.seq);
            }
            if state.json_output {
                print_json_line(&json!({ "type": "history", "messages": page.messages, "has_more": page.has_more }))?;
            } else if page.messages.is_empty() {
                println!("(no older messages)");
            } else {
                println!(
                    "{}",
                    format_history_for(
                        &state.current_label,
                        &page.messages,
                        page.has_more,
                        saved.user.id,
                        &state.users_by_id,
                        state.is_group,
                    )
                );
            }
            let _ = io::stdout().flush();
            Ok(SlashOutcome::Continue)
        }
        "/sync" => {
            let page = api
                .list_messages(
                    &saved.token,
                    state.conv_id,
                    Some(DEFAULT_HISTORY_LIMIT),
                    None,
                    Some(state.newest_seq),
                )
                .await?;
            for msg in &page.messages {
                update_seq_bounds(&mut state.oldest_seq, &mut state.newest_seq, msg.seq);
                if state.json_output {
                    print_json_line(&json!({ "type": "sync", "message": msg }))?;
                } else {
                    println!(
                        "{}",
                        format_message_line_for(
                            msg,
                            saved.user.id,
                            &state.users_by_id,
                            state.is_group,
                        )
                    );
                }
            }
            if let Some(last) = page.messages.last()
                && last.seq > 0
            {
                let _ = api.mark_read(&saved.token, state.conv_id, last.seq).await;
            }
            if page.messages.is_empty() && !state.json_output {
                println!("(up to date)");
            }
            let _ = io::stdout().flush();
            Ok(SlashOutcome::Continue)
        }
        other => {
            if !state.json_output {
                eprintln!(
                    "unknown command '{}' — try /help or /quit",
                    sanitize_terminal_text(other, false)
                );
            }
            Ok(SlashOutcome::Continue)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn bounded_line_reader_is_cancellation_safe_across_select() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let mut lines = BoundedLineReader::new(BufReader::with_capacity(4, reader), 10);

        // Write first half of a valid line, then simulate a select! cancellation before the newline.
        writer.write_all(b"hello ").await.unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        tx.send(()).unwrap();
        tokio::select! {
            biased;
            res = lines.next_line() => panic!("should not finish without newline: {res:?}"),
            _ = &mut rx => {}
        }

        // Write second half + newline -> full line must be preserved intact.
        writer.write_all(b"bot\n").await.unwrap();
        assert_eq!(
            lines.next_line().await.unwrap(),
            BoundedLine::Line("hello bot".into())
        );

        // Write start of an oversized line (> 10 bytes), cancel mid-line, then finish the line.
        writer.write_all(b"0123456789ABCDEF").await.unwrap();
        let (tx2, mut rx2) = tokio::sync::oneshot::channel::<()>();
        tx2.send(()).unwrap();
        tokio::select! {
            biased;
            res = lines.next_line() => panic!("should not finish oversized line without newline: {res:?}"),
            _ = &mut rx2 => {}
        }
        writer.write_all(b"tail\nok\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap(), BoundedLine::TooLong);
        assert_eq!(
            lines.next_line().await.unwrap(),
            BoundedLine::Line("ok".into())
        );

        drop(writer);
        assert_eq!(lines.next_line().await.unwrap(), BoundedLine::Eof);
    }
}
