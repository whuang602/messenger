use std::collections::HashMap;
use std::sync::OnceLock;

use time::{OffsetDateTime, UtcOffset};
use uuid::Uuid;

use crate::cli::client::HealthStatus;
use crate::models::{
    Conversation, ConversationKind, ConversationSummary, Message, SessionInfo, User,
};
use crate::routes::AdminRevokeSessionsResponse;
use crate::storage::{AuditReport, ValidationStats};

static LOCAL_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

/// Captures the process's local UTC offset while still single-threaded (before spawning
/// the Tokio runtime) so Unix `localtime_r` never races with concurrent `setenv`/`getenv`.
pub fn init_local_offset() {
    let _ = LOCAL_OFFSET.get_or_init(|| UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC));
}

fn local_offset() -> UtcOffset {
    *LOCAL_OFFSET.get_or_init(|| UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC))
}

/// Strips ANSI CSI/OSC/DCS/2-byte escape sequences, C0/C1 control characters,
/// DEL, and Unicode BiDi override/isolate formatting characters so untrusted
/// remote text cannot spoof terminal output or execute terminal control sequences.
pub fn sanitize_terminal_text(input: &str, allow_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // 7-bit ESC sequences (CSI, OSC, DCS/SOS/PM/APC, or 2-byte ESC sequences)
            '\x1b' => {
                match chars.peek().copied() {
                    // CSI: ESC [ <params/intermediates 0x20..=0x3F>* <final 0x40..=0x7E>
                    Some('[') => {
                        chars.next();
                        for c in chars.by_ref() {
                            if ('\x40'..='\x7e').contains(&c) {
                                break;
                            }
                        }
                    }
                    // OSC: ESC ] ... (BEL | ST)
                    Some(']') => {
                        chars.next();
                        consume_string_terminator(&mut chars, true);
                    }
                    // DCS (P), SOS (X), PM (^), APC (_): terminated by ST (ESC \)
                    Some('P' | 'X' | '^' | '_') => {
                        chars.next();
                        consume_string_terminator(&mut chars, false);
                    }
                    // Other 2-byte (or intermediate + final) ESC sequence
                    Some(_) => {
                        let next = chars.next().unwrap();
                        if (' '..='/').contains(&next) {
                            for c in chars.by_ref() {
                                if ('0'..='~').contains(&c) {
                                    break;
                                }
                            }
                        }
                    }
                    None => {}
                }
            }
            // 8-bit C1 CSI
            '\u{009b}' => {
                for c in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&c) {
                        break;
                    }
                }
            }
            // 8-bit C1 OSC / DCS / SOS / PM / APC
            '\u{009d}' => consume_string_terminator(&mut chars, true),
            '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                consume_string_terminator(&mut chars, false);
            }
            '\n' | '\u{2028}' | '\u{2029}' => {
                if allow_newlines {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            '\t' => out.push(' '),
            c if is_unsafe_terminal_char(c) => {}
            c => out.push(c),
        }
    }

    out
}

fn consume_string_terminator<I: Iterator<Item = char>>(
    chars: &mut std::iter::Peekable<I>,
    allow_bel: bool,
) {
    while let Some(c) = chars.next() {
        if (allow_bel && c == '\x07') || c == '\u{009c}' {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

fn is_unsafe_terminal_char(c: char) -> bool {
    let cp = c as u32;
    // C0 controls (0x00..=0x1F), DEL (0x7F), C1 controls (0x80..=0x9F)
    if cp <= 0x1F || (0x7F..=0x9F).contains(&cp) {
        return true;
    }
    // Unicode bidirectional formatting / override / isolate controls
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

pub fn format_local_time(ts: OffsetDateTime) -> String {
    let local = ts.to_offset(local_offset());
    format!("{:02}:{:02}", local.hour(), local.minute())
}

pub fn format_local_date(ts: OffsetDateTime) -> String {
    let local = ts.to_offset(local_offset());
    format!(
        "{:04}-{:02}-{:02}",
        local.year(),
        u8::from(local.month()),
        local.day()
    )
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
        "Server:       {}\n\
         Status:       {}\n\
         PostgreSQL:   {}\n\
         Online users: {}\n\
         db-engine:    {}\n\
         TLS:          {}\n\
         At-rest enc:  {}\n\
         Registration: {}",
        sanitize_terminal_text(server_url, false),
        sanitize_terminal_text(&h.status, false),
        sanitize_terminal_text(&h.postgres, false),
        h.online_users,
        format_bytes(h.custom_db_file_bytes),
        if h.tls { "enabled" } else { "disabled" },
        if h.encryption_at_rest {
            "enabled (AES-256-GCM)"
        } else {
            "disabled"
        },
        sanitize_terminal_text(&h.registration_mode, false),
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
        let clean_name = sanitize_terminal_text(&u.username, false);
        let name = format!("@{clean_name}{marker}");
        lines.push(format!(
            "{:<24} {:<38} {}",
            name,
            u.id,
            format_local_datetime(u.created_at),
        ));
    }
    lines.join("\n")
}

pub fn group_display_name(conv: &Conversation) -> String {
    conv.name
        .as_deref()
        .map(|n| sanitize_terminal_text(n, false))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| conv.id.to_string()[..8].to_string())
}

pub fn format_conversations(
    convs: &[ConversationSummary],
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    if convs.is_empty() {
        return "No conversations yet. Send a message with `messenger send @<user> <msg>` or create a group with `messenger group create <name> <@user1> [@user2 ...]`.".into();
    }
    let mut lines = Vec::with_capacity(convs.len() + 1);
    lines.push(format!(
        "{:<30} {:<7} {:<6} {:<38} LAST MESSAGE",
        "CONVERSATION", "UNREAD", "MSGS", "CONVERSATION ID"
    ));
    for c in convs {
        let label = match c.kind {
            ConversationKind::Direct => c
                .other_direct_member(me_id)
                .map(|id| {
                    users_by_id
                        .get(&id)
                        .map(|name| format!("@{}", sanitize_terminal_text(name, false)))
                        .unwrap_or_else(|| id.to_string())
                })
                .unwrap_or_else(|| c.id.to_string()),
            ConversationKind::Group => {
                let name = group_display_name(&c.conversation);
                let count = c.members.len();
                let unit = if count == 1 { "member" } else { "members" };
                format!("[group] {name} ({count} {unit})")
            }
        };
        let preview = match &c.last_message {
            Some(msg) => {
                let prefix = if c.kind == ConversationKind::Group {
                    users_by_id
                        .get(&msg.sender_id)
                        .map(|name| format!("@{}: ", sanitize_terminal_text(name, false)))
                        .unwrap_or_else(|| format!("{}: ", &msg.sender_id.to_string()[..8]))
                } else if msg.sender_id == me_id {
                    "you: ".to_string()
                } else {
                    String::new()
                };
                let is_e2ee = msg.content_type == crate::models::E2EE_MESSAGE_CONTENT_TYPE;
                let flat = if is_e2ee {
                    "[encrypted message]".to_string()
                } else {
                    let cleaned = sanitize_terminal_text(&msg.body, false);
                    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
                };
                let display = match &msg.attachment {
                    Some(att) => {
                        let tag = if att.content_type == "application/octet-stream" || is_e2ee {
                            "[encrypted attachment]".to_string()
                        } else {
                            let name = sanitize_terminal_text(&att.filename, false);
                            format!("[image: {name}]")
                        };
                        if flat.is_empty() || (is_e2ee && att.content_type == "application/octet-stream") {
                            tag
                        } else {
                            format!("{tag} {flat}")
                        }
                    }
                    None => flat,
                };
                truncate_graphemes(&format!("{prefix}{display}"), 44)
            }
            None => "-".into(),
        };
        lines.push(format!(
            "{:<30} {:<7} {:<6} {:<38} {}",
            label, c.unread_count, c.last_seq, c.id, preview
        ));
    }
    lines.join("\n")
}

pub fn format_history_visibility_short(share_history: bool) -> &'static str {
    if share_history { "shared" } else { "new-only" }
}

pub fn format_history_visibility_detail(share_history: bool) -> &'static str {
    if share_history {
        "on (shared — new members see prior messages)"
    } else {
        "off (new-only — new members only see messages sent after joining)"
    }
}

pub fn format_groups(groups: &[ConversationSummary]) -> String {
    if groups.is_empty() {
        return "No group conversations yet. Create one with `messenger group create <name> <@user1> [@user2 ...]`.".into();
    }
    let mut lines = Vec::with_capacity(groups.len() + 1);
    lines.push(format!(
        "{:<26} {:<8} {:<7} {:<10} {:<17} GROUP ID",
        "NAME", "MEMBERS", "UNREAD", "HISTORY", "LAST ACTIVITY"
    ));
    for g in groups {
        let name = group_display_name(&g.conversation);
        let history = format_history_visibility_short(g.share_history_with_new_members);
        let activity_ts = g
            .last_message
            .as_ref()
            .map(|m| m.created_at)
            .unwrap_or(g.created_at);
        let activity = format_local_datetime(activity_ts);
        lines.push(format!(
            "{:<26} {:<8} {:<7} {:<10} {:<17} {}",
            name,
            g.members.len(),
            g.unread_count,
            history,
            activity,
            g.id
        ));
    }
    lines.join("\n")
}

pub(crate) fn sort_group_members(
    members: &[Uuid],
    creator_id: Option<Uuid>,
    users_by_id: &HashMap<Uuid, String>,
) -> Vec<Uuid> {
    let mut ordered = members.to_vec();
    ordered.sort_by(|a, b| {
        let a_owner = creator_id == Some(*a);
        let b_owner = creator_id == Some(*b);
        b_owner.cmp(&a_owner).then_with(|| {
            let a_name = users_by_id.get(a).map(String::as_str).unwrap_or("");
            let b_name = users_by_id.get(b).map(String::as_str).unwrap_or("");
            a_name.cmp(b_name).then_with(|| a.cmp(b))
        })
    });
    ordered
}

pub fn format_group_members(
    conv: &Conversation,
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    let name = group_display_name(conv);
    let count = conv.members.len();
    let unit = if count == 1 { "member" } else { "members" };
    let ordered = sort_group_members(&conv.members, conv.creator_id, users_by_id);

    let mut lines = Vec::with_capacity(ordered.len() + 3);
    lines.push(format!("Group: {name} ({}) — {count} {unit}", conv.id));
    lines.push(format!(
        "History for new members: {}",
        format_history_visibility_detail(conv.share_history_with_new_members)
    ));
    lines.push(format!("{:<30} {:<38} ROLE", "USERNAME", "ID"));
    for uid in ordered {
        let base = users_by_id
            .get(&uid)
            .map(|n| format!("@{}", sanitize_terminal_text(n, false)))
            .unwrap_or_else(|| uid.to_string());
        let is_owner = conv.creator_id == Some(uid);
        let is_me = uid == me_id;
        let label = match (is_owner, is_me) {
            (true, true) => format!("{base} (owner) (you)"),
            (true, false) => format!("{base} (owner)"),
            (false, true) => format!("{base} (you)"),
            (false, false) => base,
        };
        let role = if is_owner { "owner" } else { "member" };
        lines.push(format!("{:<30} {:<38} {role}", label, uid));
    }
    lines.join("\n")
}

/// Truncates a single-line preview to at most `max_graphemes` visible grapheme
/// clusters without splitting multi-codepoint emojis (ZWJ sequences, flags,
/// skin-tone modifiers, keycaps, variation selectors) or combining diacritics.
/// Standalone zero-width/invisible format characters are omitted so they cannot
/// exhaust the preview budget.
fn truncate_graphemes(s: &str, max_graphemes: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut chars = s.chars();

    while let Some(cluster) = next_visible_grapheme(&mut chars) {
        if count == max_graphemes {
            out.push('…');
            return out;
        }
        out.push_str(&cluster);
        count += 1;
    }

    out
}

fn next_visible_grapheme(chars: &mut std::str::Chars<'_>) -> Option<String> {
    let first = loop {
        let ch = chars.next()?;
        if !is_standalone_zero_width(ch) {
            break ch;
        }
    };

    let mut cluster = String::new();
    cluster.push(first);

    // Pair consecutive Regional Indicator symbols (country flags like 🇺🇸) 2-by-2.
    if is_regional_indicator(first) {
        let mut look = chars.clone();
        if let Some(second) = look.next()
            && is_regional_indicator(second)
        {
            cluster.push(second);
            *chars = look;
        }
    }

    loop {
        let mut look = chars.clone();
        let Some(next) = look.next() else {
            break;
        };

        if is_cluster_extender(next) {
            cluster.push(next);
            *chars = look;
            continue;
        }

        // ZWJ joins the following visible scalar into the same emoji cluster
        // (e.g. 👨‍👩‍👧‍👦, ❤️‍🔥, 🏳️‍🌈). A trailing/non-joining ZWJ is dropped.
        if next == '\u{200D}' {
            let mut after_zwj = look.clone();
            if let Some(joined) = after_zwj.next()
                && !joined.is_whitespace()
                && !is_standalone_zero_width(joined)
            {
                cluster.push(next);
                cluster.push(joined);
                *chars = after_zwj;
                continue;
            }
            *chars = look;
            break;
        }

        break;
    }

    Some(cluster)
}

fn is_regional_indicator(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

fn is_standalone_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
    )
}

fn is_cluster_extender(c: char) -> bool {
    matches!(
        c,
        // Combining Diacritical Marks & Extended/Supplement/Symbols/Half Marks
        '\u{0300}'..='\u{036F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05BD}'
            | '\u{05BF}'
            | '\u{05C1}'..='\u{05C2}'
            | '\u{05C4}'..='\u{05C5}'
            | '\u{05C7}'
            | '\u{0610}'..='\u{061A}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06DC}'
            | '\u{06DF}'..='\u{06E4}'
            | '\u{06E7}'..='\u{06E8}'
            | '\u{06EA}'..='\u{06ED}'
            | '\u{0900}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{3099}'..='\u{309A}'
            | '\u{FE20}'..='\u{FE2F}'
            // Variation Selectors (including VS16 U+FE0F)
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0100}'..='\u{E01EF}'
            // Emoji Fitzpatrick skin-tone modifiers
            | '\u{1F3FB}'..='\u{1F3FF}'
            // Emoji subdivision flag tag characters + cancel tag (e.g. 🏴󠁧󠁢󠁳󠁣󠁴󠁿)
            | '\u{E0020}'..='\u{E007F}'
    )
}

pub fn format_message_line(
    msg: &Message,
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    format_message_line_for(msg, me_id, users_by_id, false)
}

pub(crate) fn render_message_body(msg: &Message, allow_newlines: bool) -> String {
    let is_e2ee = msg.content_type == crate::models::E2EE_MESSAGE_CONTENT_TYPE;
    let safe_body = if is_e2ee {
        "[encrypted message]".to_string()
    } else {
        sanitize_terminal_text(&msg.body, allow_newlines)
    };
    match &msg.attachment {
        Some(att) => {
            let size = format_bytes(u64::try_from(att.byte_size).ok());
            let tag = if att.content_type == "application/octet-stream" || is_e2ee {
                format!("[encrypted attachment ({size}) id={}]", att.id)
            } else {
                let name = sanitize_terminal_text(&att.filename, false);
                format!("[image: {name} ({size}) id={}]", att.id)
            };
            if safe_body.is_empty() || (is_e2ee && att.content_type == "application/octet-stream") {
                tag
            } else {
                format!("{tag} {safe_body}")
            }
        }
        None => safe_body,
    }
}

pub(crate) fn resolve_sender_handle(sender_id: Uuid, users_by_id: &HashMap<Uuid, String>) -> String {
    users_by_id
        .get(&sender_id)
        .map(|name| format!("@{}", sanitize_terminal_text(name, false)))
        .unwrap_or_else(|| sender_id.to_string()[..8].to_string())
}

pub fn format_message_line_for(
    msg: &Message,
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
    is_group: bool,
) -> String {
    let time = format_local_time(msg.created_at);
    let sender = if !is_group && msg.sender_id == me_id {
        "you".to_string()
    } else {
        resolve_sender_handle(msg.sender_id, users_by_id)
    };
    let receipt = if !is_group && msg.sender_id == me_id {
        if msg.delivered_at.is_some() {
            "  [✓✓]"
        } else {
            "  [✓]"
        }
    } else {
        ""
    };
    let rendered_body = render_message_body(msg, true);
    format!(
        "[{time}] #{:<4} {}: {rendered_body}{receipt}",
        msg.seq, sender
    )
}

pub fn format_watch_group_message(
    group_name: &str,
    msg: &Message,
    users_by_id: &HashMap<Uuid, String>,
) -> String {
    let time = format_local_time(msg.created_at);
    let safe_group = sanitize_terminal_text(group_name, false);
    let sender = resolve_sender_handle(msg.sender_id, users_by_id);
    let rendered_body = render_message_body(msg, true);
    format!(
        "[{time}] #{:<4} [{safe_group}] {sender}: {rendered_body}",
        msg.seq
    )
}

pub fn format_history_for(
    peer_label: &str,
    messages: &[Message],
    has_more: bool,
    me_id: Uuid,
    users_by_id: &HashMap<Uuid, String>,
    is_group: bool,
) -> String {
    let safe_peer = sanitize_terminal_text(peer_label, false);
    if messages.is_empty() {
        return if is_group {
            format!("No messages in group \"{safe_peer}\" yet.")
        } else {
            format!("No messages with {safe_peer} yet.")
        };
    }
    let mut lines = Vec::new();
    let mut last_date = String::new();
    for msg in messages {
        let date = format_local_date(msg.created_at);
        if date != last_date {
            lines.push(format!("--- {date} ---"));
            last_date = date;
        }
        lines.push(format_message_line_for(msg, me_id, users_by_id, is_group));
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
         db-engine:     {} (live: {}, dead: {}, keys: {}, compactions: {}, queue depth: {})",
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
        format_bytes(Some(stats.custom_db_live_bytes)),
        format_bytes(Some(stats.custom_db_dead_bytes)),
        stats.custom_db_live_keys,
        stats.custom_db_compactions,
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
                format_rfc3339(ev.timestamp),
                ev.kind,
                sanitize_terminal_text(&ev.operation, false),
                sanitize_terminal_text(&ev.key_or_id, false),
                sanitize_terminal_text(&ev.details, false)
            ));
        }
    }
    out
}

fn format_rfc3339(ts: OffsetDateTime) -> String {
    ts.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| ts.to_string())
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
         Counts:        users={} sessions={} conversations={} messages={} attachments={} e2ee_identities={} e2ee_devices={} e2ee_envelopes={} e2ee_backups={}",
        format_rfc3339(report.checked_at),
        report.users_checked,
        report.sessions_checked,
        report.conversations_checked,
        report.messages_checked,
        report.attachments_checked,
        report.e2ee_identities_checked,
        report.e2ee_devices_checked,
        report.e2ee_envelopes_checked,
        report.e2ee_backups_checked,
    );
    if !report.discrepancies.is_empty() {
        out.push_str(&format!(
            "\n\nDiscrepancies ({}):",
            report.discrepancies.len()
        ));
        for d in &report.discrepancies {
            out.push_str(&format!(
                "\n  - {}:{} — {}",
                sanitize_terminal_text(&d.entity_type, false),
                sanitize_terminal_text(&d.entity_id, false),
                sanitize_terminal_text(&d.issue, false)
            ));
        }
    }
    out
}

fn format_local_datetime(ts: OffsetDateTime) -> String {
    format!("{} {}", format_local_date(ts), format_local_time(ts))
}

pub fn format_sessions(sessions: &[SessionInfo]) -> String {
    if sessions.is_empty() {
        return "No active sessions.".into();
    }
    let mut lines = Vec::with_capacity(sessions.len() + 1);
    lines.push(format!(
        "{:<38} {:<8} {:<17} {:<17} {:<17} CLIENT",
        "ID", "CURRENT", "LAST SEEN", "CREATED", "EXPIRES"
    ));
    for s in sessions {
        let current = if s.is_current { "yes" } else { "no" };
        let last_seen = format_local_datetime(s.last_seen_at);
        let created = format_local_datetime(s.created_at);
        let expires = s
            .expires_at
            .map(format_local_datetime)
            .unwrap_or_else(|| "never".to_string());
        let client = s
            .user_agent
            .as_deref()
            .map(|ua| sanitize_terminal_text(ua, false))
            .filter(|ua| !ua.is_empty())
            .unwrap_or_else(|| "-".to_string());
        lines.push(format!(
            "{:<38} {:<8} {:<17} {:<17} {:<17} {}",
            s.id, current, last_seen, created, expires, client
        ));
    }
    lines.join("\n")
}

pub fn format_admin_revoke_sessions(resp: &AdminRevokeSessionsResponse) -> String {
    format!(
        "User ID:                 {}\n\
         Revoked sessions:        {}\n\
         Disconnected WebSockets: {}",
        resp.user_id, resp.revoked_sessions, resp.disconnected_ws
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_csi_osc_c0_c1_and_bidi() {
        let evil = "hi \x1b[31mred\x1b[0m \x1b]52;c;YWJj\x07 \x1b]0;title\x1b\\ \r\x08\x07\u{009b}2J\u{202e}spoof\u{202c}\u{2066}iso\u{2069} ok";
        let cleaned = sanitize_terminal_text(evil, false);
        assert_eq!(cleaned, "hi red   spoofiso ok");
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\x07'));
        assert!(!cleaned.contains('\u{202e}'));
    }

    #[test]
    fn sanitize_respects_allow_newlines() {
        assert_eq!(sanitize_terminal_text("line1\nline2\t!", true), "line1\nline2 !");
        assert_eq!(sanitize_terminal_text("line1\nline2\t!", false), "line1 line2 !");
        assert_eq!(
            sanitize_terminal_text("a\u{2028}b\u{2029}c", false),
            "a b c"
        );
        assert_eq!(
            sanitize_terminal_text("a\u{2028}b\u{2029}c", true),
            "a\nb\nc"
        );
    }

    #[test]
    fn format_conversations_sanitizes_preview_before_truncation() {
        use crate::models::{Conversation, ConversationKind, utc_now_micros};

        let me = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let mut users = HashMap::new();
        users.insert(peer, "bob\x1b[31m".to_string());

        // Long body where an ANSI escape starts right around the 44-char truncation boundary.
        let body = format!(
            "{}\x1b[31;1;4mTRUNCATED_ESC_PAYLOAD\x1b[0m",
            "a".repeat(40)
        );
        let summary = ConversationSummary {
            conversation: Conversation {
                id: conv_id,
                kind: ConversationKind::Direct,
                direct_key: Some(format!("{me}:{peer}")),
                name: None,
                creator_id: None,
                share_history_with_new_members: false,
                current_e2ee_epoch: 0,
                members: vec![me, peer],
                last_seq: 3,
                created_at: utc_now_micros(),
            },
            last_read_seq: 1,
            unread_count: 2,
            last_message: Some(Message {
                id: Uuid::new_v4(),
                conversation_id: conv_id,
                seq: 3,
                sender_id: peer,
                recipient_id: Some(me),
                content_type: "text/plain".into(),
                body,
                attachment: None,
                created_at: utc_now_micros(),
                delivered_at: None,
            }),
        };

        let rendered = format_conversations(&[summary], me, &users);
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.contains("@bob"));
        assert!(rendered.contains(&format!("{}TRUN…", "a".repeat(40))));
    }

    #[test]
    fn truncate_graphemes_preserves_zwj_flags_combining_and_ignores_zwsp() {
        // 10 ZWJ family emojis fit well within 44 grapheme clusters (not truncated).
        let families_10 = format!("you: {}", "👨\u{200d}👩\u{200d}👧\u{200d}👦".repeat(10));
        assert_eq!(truncate_graphemes(&families_10, 44), families_10);

        // 50 ZWJ family emojis truncate to 39 complete families after "you: " + ellipsis.
        let families_50 = format!("you: {}", "👨\u{200d}👩\u{200d}👧\u{200d}👦".repeat(50));
        assert_eq!(
            truncate_graphemes(&families_50, 44),
            format!("you: {}…", "👨\u{200d}👩\u{200d}👧\u{200d}👦".repeat(39))
        );

        // Tag-sequence Scotland flag (7 code points per cluster) never splits mid-tag.
        let scotland = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
        assert_eq!(
            truncate_graphemes(&scotland.repeat(5), 3),
            format!("{}…", scotland.repeat(3))
        );

        // VS16 + ZWJ emoji ❤️‍🔥 never splits to orphan ❤.
        let heart_fire = "❤\u{fe0f}\u{200d}🔥";
        assert_eq!(
            truncate_graphemes(&heart_fire.repeat(4), 2),
            format!("{}…", heart_fire.repeat(2))
        );

        // Regional-indicator flags pair 2-by-2 (never split in half).
        assert_eq!(truncate_graphemes("🇺🇸🇯🇵🇨🇦", 2), "🇺🇸🇯🇵…");

        // Combining diacritics stay attached to their base character.
        let nfd_e = "e\u{0301}";
        assert_eq!(
            truncate_graphemes(&nfd_e.repeat(5), 3),
            format!("{}…", nfd_e.repeat(3))
        );

        // Standalone zero-width chars do not consume the visible preview budget.
        let zwsp_prefixed = format!("{}visible text", "\u{200b}".repeat(40));
        assert_eq!(truncate_graphemes(&zwsp_prefixed, 44), "visible text");
    }

    #[test]
    fn formats_groups_conversations_members_and_watch_with_sanitization() {
        use crate::models::{Conversation, ConversationKind, utc_now_micros};

        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let carol = Uuid::new_v4();
        let group_id = Uuid::new_v4();

        let mut users = HashMap::new();
        users.insert(alice, "alice".to_string());
        users.insert(bob, "bob\x1b[31m".to_string());
        users.insert(carol, "carol".to_string());

        let msg = Message {
            id: Uuid::new_v4(),
            conversation_id: group_id,
            seq: 4,
            sender_id: alice,
            recipient_id: None,
            content_type: "text/plain".into(),
            body: "hello \x1b[32mteam\x1b[0m".into(),
            attachment: None,
            created_at: utc_now_micros(),
            delivered_at: Some(utc_now_micros()),
        };

        let group_conv = Conversation {
            id: group_id,
            kind: ConversationKind::Group,
            direct_key: None,
            name: Some("Design \x1b[31mTeam\x1b[0m".into()),
            creator_id: Some(alice),
            share_history_with_new_members: false,
            current_e2ee_epoch: 0,
            members: vec![alice, bob, carol],
            last_seq: 4,
            created_at: utc_now_micros(),
        };

        let summary = ConversationSummary {
            conversation: group_conv.clone(),
            last_read_seq: 2,
            unread_count: 2,
            last_message: Some(msg.clone()),
        };

        let convs_out = format_conversations(std::slice::from_ref(&summary), alice, &users);
        assert!(!convs_out.contains('\x1b'));
        assert!(convs_out.contains("[group] Design Team (3 members)"));
        assert!(convs_out.contains("@alice: hello team"));

        let groups_out = format_groups(std::slice::from_ref(&summary));
        assert!(!groups_out.contains('\x1b'));
        assert!(groups_out.contains("Design Team"));
        assert!(groups_out.contains("new-only"));
        assert!(groups_out.contains(&group_id.to_string()));

        let members_out = format_group_members(&group_conv, alice, &users);
        assert!(!members_out.contains('\x1b'));
        assert!(members_out.contains("History for new members: off (new-only"));
        assert!(members_out.contains("@alice (owner) (you)"));
        assert!(members_out.contains("@bob"));
        assert!(members_out.contains("@carol"));

        let mut shared_conv = group_conv.clone();
        shared_conv.share_history_with_new_members = true;
        let mut shared_summary = summary.clone();
        shared_summary.conversation = shared_conv.clone();
        let shared_groups_out = format_groups(std::slice::from_ref(&shared_summary));
        assert!(shared_groups_out.contains("shared"));
        let shared_members_out = format_group_members(&shared_conv, alice, &users);
        assert!(shared_members_out.contains("History for new members: on (shared"));

        // Group history lines always show @sender (including self) and omit 1-1 ✓✓ receipts.
        let group_line = format_message_line_for(&msg, alice, &users, true);
        assert!(!group_line.contains('\x1b'));
        assert!(group_line.contains("@alice: hello team"));
        assert!(!group_line.contains('✓'));

        // 1-1 history lines preserve "you" and ✓✓ receipt semantics.
        let dm_line = format_message_line_for(&msg, alice, &users, false);
        assert!(dm_line.contains("you: hello team"));
        assert!(dm_line.contains("[✓✓]"));

        // Watch group message renders `[group-name] @sender: ...` safely.
        let watch_line = format_watch_group_message("Design \x1b[31mTeam\x1b[0m", &msg, &users);
        assert!(!watch_line.contains('\x1b'));
        assert!(watch_line.contains("[Design Team] @alice: hello team"));
    }

    #[test]
    fn formats_sessions_and_sanitizes_user_agent() {
        use crate::models::utc_now_micros;

        assert_eq!(format_sessions(&[]), "No active sessions.");

        let now = utc_now_micros();
        let s1 = SessionInfo {
            id: Uuid::new_v4(),
            user_agent: Some("messenger-cli/0.1.0 \x1b[31mEVIL\x1b[0m\u{202e}".into()),
            created_at: now,
            last_seen_at: now,
            expires_at: Some(now + time::Duration::days(30)),
            is_current: true,
        };
        let s2 = SessionInfo {
            id: Uuid::new_v4(),
            user_agent: None,
            created_at: now,
            last_seen_at: now,
            expires_at: None,
            is_current: false,
        };

        let rendered = format_sessions(&[s1.clone(), s2.clone()]);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202e}'));
        assert!(rendered.contains("ID"));
        assert!(rendered.contains("CURRENT"));
        assert!(rendered.contains("LAST SEEN"));
        assert!(rendered.contains("CREATED"));
        assert!(rendered.contains("EXPIRES"));
        assert!(rendered.contains("CLIENT"));
        assert!(rendered.contains(&s1.id.to_string()));
        assert!(rendered.contains("messenger-cli/0.1.0 EVIL"));
        assert!(rendered.contains("yes"));
        assert!(rendered.contains(&s2.id.to_string()));
        assert!(rendered.contains("never"));
        assert!(rendered.contains("no"));

        let uid = Uuid::new_v4();
        let admin_out = format_admin_revoke_sessions(&AdminRevokeSessionsResponse {
            user_id: uid,
            revoked_sessions: 3,
            disconnected_ws: 2,
        });
        assert!(admin_out.contains(&uid.to_string()));
        assert!(admin_out.contains("Revoked sessions:        3"));
        assert!(admin_out.contains("Disconnected WebSockets: 2"));
    }

    #[test]
    fn renders_e2ee_message_and_encrypted_attachment_placeholders() {
        use crate::models::{AttachmentMeta, Conversation, ConversationKind, ConversationSummary, E2EE_MESSAGE_CONTENT_TYPE, Message, utc_now_micros};

        let now = utc_now_micros();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let att_id = Uuid::new_v4();
        let users = HashMap::from([(alice, "alice".to_string()), (bob, "bob".to_string())]);

        let e2ee_msg = Message {
            id: Uuid::new_v4(),
            conversation_id: conv_id,
            seq: 1,
            sender_id: alice,
            recipient_id: Some(bob),
            content_type: E2EE_MESSAGE_CONTENT_TYPE.into(),
            body: r#"{"v":1,"epoch":1,"nonce":"AAAA","ct":"RAW_CIPHERTEXT_SHOULD_NOT_DISPLAY"}"#.into(),
            attachment: None,
            created_at: now,
            delivered_at: None,
        };
        let rendered_line = format_message_line_for(&e2ee_msg, bob, &users, false);
        assert!(rendered_line.contains("[encrypted message]"));
        assert!(!rendered_line.contains("RAW_CIPHERTEXT_SHOULD_NOT_DISPLAY"));

        let e2ee_att_msg = Message {
            attachment: Some(AttachmentMeta {
                id: att_id,
                conversation_id: conv_id,
                uploader_id: alice,
                content_type: "application/octet-stream".into(),
                filename: "encrypted.bin".into(),
                byte_size: 4096,
                sha256: "00".repeat(32),
                created_at: now,
            }),
            ..e2ee_msg.clone()
        };
        let rendered_att = format_message_line_for(&e2ee_att_msg, bob, &users, false);
        assert!(rendered_att.contains("[encrypted attachment"));
        assert!(!rendered_att.contains("[image:"));
        assert!(!rendered_att.contains("RAW_CIPHERTEXT_SHOULD_NOT_DISPLAY"));

        let table = format_conversations(
            &[ConversationSummary {
                conversation: Conversation {
                    id: conv_id,
                    kind: ConversationKind::Direct,
                    direct_key: Some(format!("{alice}:{bob}")),
                    name: None,
                    creator_id: None,
                    share_history_with_new_members: false,
                    current_e2ee_epoch: 1,
                    members: vec![alice, bob],
                    last_seq: 1,
                    created_at: now,
                },
                last_read_seq: 0,
                unread_count: 1,
                last_message: Some(e2ee_msg),
            }],
            bob,
            &users,
        );
        assert!(table.contains("[encrypted message]"));
        assert!(!table.contains("RAW_CIPHERTEXT_SHOULD_NOT_DISPLAY"));
    }
}
