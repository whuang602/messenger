use std::collections::HashMap;

use chrono::{DateTime, Local, Utc};
use uuid::Uuid;

use crate::cli::client::HealthStatus;
use crate::models::{Conversation, Message, User};
use crate::storage::{AuditReport, ValidationStats};

pub fn format_local_time(ts: DateTime<Utc>) -> String {
    ts.with_timezone(&Local).format("%H:%M").to_string()
}

pub fn format_local_date(ts: DateTime<Utc>) -> String {
    ts.with_timezone(&Local).format("%Y-%m-%d").to_string()
}

pub fn format_bytes(bytes: Option<u64>) -> String {
    match bytes {
        None => "-".into(),
        Some(b) if b < 1024 => format!("{b} B"),
        Some(b) if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        Some(b) => format!("{:.2} MB", b as f64 / (1024.0 * 1024.0)),
    }
}

pub fn format_health(server_url: &str, h: &HealthStatus) -> String {
    format!(
        "Server:       {server_url}\n\
         Status:       {}\n\
         PostgreSQL:   {}\n\
         Online users: {}\n\
         db-engine:    {}",
        h.status,
        h.postgres,
        h.online_users,
        format_bytes(h.custom_db_file_bytes)
    )
}

pub fn format_users(users: &[User], me_id: Uuid) -> String {
    if users.is_empty() {
        return "No registered users.".into();
    }
    let mut lines = Vec::with_capacity(users.len() + 1);
    lines.push(format!("{:<24} {:<38} CREATED", "USERNAME", "ID"));
    for u in users {
        let marker = if u.id == me_id { " (you)" } else { "" };
        let name = format!("@{}{}", u.username, marker);
        lines.push(format!(
            "{:<24} {:<38} {}",
            name,
            u.id,
            u.created_at.with_timezone(&Local).format("%Y-%m-%d %H:%M")
        ));
    }
    lines.join("\n")
}

pub fn format_conversations(
    convs: &[Conversation],
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    if convs.is_empty() {
        return "No conversations yet. Send a message with `messenger send @<user> <msg>`.".into();
    }
    let mut lines = Vec::with_capacity(convs.len() + 1);
    lines.push(format!(
        "{:<22} {:<8} {:<38} CREATED",
        "PEER", "MSGS", "CONVERSATION ID"
    ));
    for c in convs {
        let peer = c
            .other_direct_member(me_id)
            .map(|id| {
                users_by_id
                    .get(&id)
                    .map(|name| format!("@{name}"))
                    .unwrap_or_else(|| id.to_string())
            })
            .unwrap_or_else(|| "(group)".into());
        lines.push(format!(
            "{:<22} {:<8} {:<38} {}",
            peer,
            c.last_seq,
            c.id,
            c.created_at.with_timezone(&Local).format("%Y-%m-%d %H:%M")
        ));
    }
    lines.join("\n")
}

pub fn format_message_line(
    msg: &Message,
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    let time = format_local_time(msg.created_at);
    let sender = if msg.sender_id == me_id {
        "you".to_string()
    } else {
        users_by_id
            .get(&msg.sender_id)
            .map(|name| format!("@{name}"))
            .unwrap_or_else(|| msg.sender_id.to_string()[..8].to_string())
    };
    let receipt = if msg.sender_id == me_id {
        if msg.delivered_at.is_some() {
            "  [✓✓]"
        } else {
            "  [✓]"
        }
    } else {
        ""
    };
    format!("[{time}] #{:<4} {}: {}{receipt}", msg.seq, sender, msg.body)
}

pub fn format_history(
    peer_label: &str,
    messages: &[Message],
    has_more: bool,
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    if messages.is_empty() {
        return format!("No messages with {peer_label} yet.");
    }
    let mut lines = Vec::new();
    let mut last_date = String::new();
    for msg in messages {
        let date = format_local_date(msg.created_at);
        if date != last_date {
            lines.push(format!("--- {date} ---"));
            last_date = date;
        }
        lines.push(format_message_line(msg, me_id, users_by_id));
    }
    if has_more
        && let Some(oldest) = messages.first()
    {
        lines.push(format!(
            "(more messages exist — pass `--before-seq {}` or `--after-seq {}` to page)",
            oldest.seq,
            messages.last().map(|m| m.seq).unwrap_or(oldest.seq)
        ));
    }
    lines.join("\n")
}

pub fn format_validation_stats(stats: &ValidationStats) -> String {
    let mut out = format!(
        "Mirror mode:   {}\n\
         Writes:        {}/{} succeeded ({} errors)\n\
         Reads checked: {}/{} matched ({} mismatches, {} errors)\n\
         Avg write ms:  PG {:.2} ms | db-engine {:.2} ms\n\
         Avg read ms:   PG {:.2} ms | db-engine {:.2} ms\n\
         db-engine:     {} (queue depth: {})",
        stats.mirror_mode,
        stats.writes_succeeded,
        stats.writes_attempted,
        stats.write_errors,
        stats.reads_matched,
        stats.reads_checked,
        stats.read_mismatches,
        stats.read_errors,
        stats.avg_postgres_write_ms,
        stats.avg_custom_db_write_ms,
        stats.avg_postgres_read_ms,
        stats.avg_custom_db_read_ms,
        format_bytes(stats.custom_db_file_bytes),
        stats.custom_db_queue_depth,
    );

    if !stats.recent_discrepancies.is_empty() {
        out.push_str(&format!(
            "\n\nRecent discrepancies ({}):",
            stats.recent_discrepancies.len()
        ));
        for ev in &stats.recent_discrepancies {
            out.push_str(&format!(
                "\n  - [{}] {:?} on {} ({}): {}",
                ev.timestamp.to_rfc3339(),
                ev.kind,
                ev.operation,
                ev.key_or_id,
                ev.details
            ));
        }
    }
    out
}

pub fn format_audit_report(report: &AuditReport) -> String {
    let status = if report.in_sync {
        "IN SYNC (100% 1-to-1 parity between PostgreSQL and db-engine)"
    } else {
        "OUT OF SYNC (discrepancies detected)"
    };
    let mut out = format!(
        "Audit status:  {status}\n\
         Checked at:    {}\n\
         Counts:        users={} sessions={} conversations={} messages={}",
        report.checked_at.to_rfc3339(),
        report.users_checked,
        report.sessions_checked,
        report.conversations_checked,
        report.messages_checked,
    );
    if !report.discrepancies.is_empty() {
        out.push_str(&format!(
            "\n\nDiscrepancies ({}):",
            report.discrepancies.len()
        ));
        for d in &report.discrepancies {
            out.push_str(&format!(
                "\n  - {}:{} — {}",
                d.entity_type, d.entity_id, d.issue
            ));
        }
    }
    out
}
