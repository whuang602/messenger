use std::collections::{HashMap, HashSet};

use super::*;

pub(super) fn put_user(op: &mut OpBatch<'_, '_>, user: &User) -> StorageResult<()> {
    op.put_json(user_key(user.id).to_vec(), user)?;
    op.set(
        user_by_name_key(&user.username),
        user.id.to_string().into_bytes(),
    );
    Ok(())
}

pub(super) fn put_user_credentials(
    op: &mut OpBatch<'_, '_>,
    creds: &UserCredentials,
) -> StorageResult<()> {
    op.put_json(user_key(creds.user.id).to_vec(), creds)?;
    op.set(
        user_by_name_key(&creds.user.username),
        creds.user.id.to_string().into_bytes(),
    );
    Ok(())
}

pub(crate) fn get_user_by_id(engine: &Engine, id: Uuid) -> StorageResult<Option<User>> {
    get_json(engine, &user_key(id))
}

pub(crate) fn get_user_by_username(
    engine: &Engine,
    username: &str,
) -> StorageResult<Option<User>> {
    let Some(id) = get_uuid(engine, &user_by_name_key(username))? else {
        return Ok(None);
    };
    get_json(engine, &user_key(id))
}

pub(crate) fn get_user_credentials_by_username(
    engine: &Engine,
    username: &str,
) -> StorageResult<Option<UserCredentials>> {
    let Some(id) = get_uuid(engine, &user_by_name_key(username))? else {
        return Ok(None);
    };
    get_json(engine, &user_key(id))
}

pub(crate) fn list_users(engine: &Engine) -> StorageResult<Vec<User>> {
    let entries = scan_prefix(engine, b"user:")?;
    let mut users = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        users.push(serde_json::from_slice::<User>(&bytes)?);
    }
    users.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(users)
}

pub(crate) fn list_user_credentials(engine: &Engine) -> StorageResult<Vec<UserCredentials>> {
    let entries = scan_prefix(engine, b"user:")?;
    let mut users = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        users.push(serde_json::from_slice::<UserCredentials>(&bytes)?);
    }
    users.sort_by(|a, b| {
        a.user
            .created_at
            .cmp(&b.user.created_at)
            .then(a.user.id.cmp(&b.user.id))
    });
    Ok(users)
}

pub(super) fn put_session(op: &mut OpBatch<'_, '_>, session: &Session) -> StorageResult<()> {
    op.put_json(session_key(&session.token), session)
}

pub(crate) fn get_session(engine: &Engine, token: &str) -> StorageResult<Option<Session>> {
    get_json(engine, &session_key(token))
}

pub(crate) fn get_session_with_user(
    engine: &Engine,
    token: &str,
) -> StorageResult<Option<(Session, User)>> {
    let Some(session) = get_json::<_, Session>(engine, &session_key(token))? else {
        return Ok(None);
    };
    let Some(user) = get_json::<_, User>(engine, &user_key(session.user_id))? else {
        return Ok(None);
    };
    Ok(Some((session, user)))
}

pub(super) fn delete_session(op: &mut OpBatch<'_, '_>, token: &str) -> StorageResult<()> {
    let key = session_key(token);
    if op.contains_raw(&key) {
        op.delete(key);
    }
    Ok(())
}

pub(super) fn delete_sessions(op: &mut OpBatch<'_, '_>, tokens: &[String]) -> StorageResult<()> {
    for token in tokens {
        let key = session_key(token);
        if op.contains_raw(&key) {
            op.delete(key);
        }
    }
    Ok(())
}

pub(super) fn change_password(
    op: &mut OpBatch<'_, '_>,
    user_id: Uuid,
    password_hash: &str,
    deleted_tokens: &[String],
    new_session: Option<&Session>,
) -> StorageResult<()> {
    let u_key = user_key(user_id);
    let Some(mut creds) = get_json::<_, UserCredentials>(op, &u_key)? else {
        return Err(StorageError::NotFound(format!(
            "user {user_id} missing in custom db during change_password"
        )));
    };
    creds.password_hash = Some(password_hash.to_string());

    op.put_json(u_key.to_vec(), &creds)?;
    op.set(
        user_by_name_key(&creds.user.username),
        creds.user.id.to_string().into_bytes(),
    );
    for token in deleted_tokens {
        let key = session_key(token);
        if op.contains_raw(&key) {
            op.delete(key);
        }
    }
    if let Some(session) = new_session {
        op.put_json(session_key(&session.token), session)?;
    }
    Ok(())
}

pub(super) fn touch_session(
    op: &mut OpBatch<'_, '_>,
    token: &str,
    last_seen_at: OffsetDateTime,
) -> StorageResult<bool> {
    let key = session_key(token);
    let Some(mut session) = get_json::<_, Session>(op, &key)? else {
        return Err(StorageError::NotFound(
            "session missing in custom db during touch_session".into(),
        ));
    };
    if session.last_seen_at >= last_seen_at {
        return Ok(false);
    }
    session.last_seen_at = last_seen_at;
    op.put_json(key, &session)?;
    Ok(true)
}

pub(crate) fn list_sessions(engine: &Engine) -> StorageResult<Vec<Session>> {
    let entries = scan_prefix(engine, b"session:")?;
    let mut sessions = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        sessions.push(serde_json::from_slice::<Session>(&bytes)?);
    }
    sessions.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.token.cmp(&b.token)));
    Ok(sessions)
}

pub(crate) fn list_user_sessions(
    engine: &Engine,
    user_id: Uuid,
) -> StorageResult<Vec<Session>> {
    let entries = scan_prefix(engine, b"session:")?;
    let mut sessions = Vec::new();
    for (_, bytes) in entries {
        let session: Session = serde_json::from_slice(&bytes)?;
        if session.user_id == user_id {
            sessions.push(session);
        }
    }
    sessions.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then(b.id.cmp(&a.id))
    });
    Ok(sessions)
}

pub(super) fn purge_sessions_for_migration_v4(engine: &Engine) -> StorageResult<usize> {
    if engine.contains_key(AUTH_V4_MIGRATED_KEY.as_bytes()) {
        return Ok(0);
    }
    let keys = engine.keys_with_prefix(b"session:");
    let purged = keys.len();
    let mut batch = WriteBatch::new();
    for key in keys {
        batch.delete(key);
    }
    batch.set(AUTH_V4_MIGRATED_KEY.as_bytes(), b"1");
    commit_batch(engine, &batch)?;
    Ok(purged)
}

pub(super) fn sync_sessions_for_migration_v7(
    engine: &Engine,
    pg_sessions: &[Session],
) -> StorageResult<usize> {
    if engine.contains_key(SESSION_V7_MIGRATED_KEY.as_bytes()) {
        return Ok(0);
    }
    let existing_keys = engine.keys_with_prefix(b"session:");
    let mut batch = WriteBatch::new();
    for key in existing_keys {
        batch.delete(key);
    }
    for session in pg_sessions {
        batch_put_json(&mut batch, &session_key(&session.token), session)?;
    }
    batch.set(SESSION_V7_MIGRATED_KEY.as_bytes(), b"1");
    commit_batch(engine, &batch)?;
    Ok(pg_sessions.len())
}

pub(super) fn sync_escaped_bodies_for_migration_v8(
    engine: &Engine,
    pg_escaped_bodies: &[(Uuid, String)],
) -> StorageResult<usize> {
    if engine.contains_key(BODY_V8_MIGRATED_KEY.as_bytes()) {
        return Ok(0);
    }
    let mut batch = WriteBatch::new();
    let mut updated = 0usize;
    for (msg_id, pg_body) in pg_escaped_bodies {
        let Some(expected_unescaped) =
            pg_body.strip_prefix(crate::crypto::PLAINTEXT_BODY_ESCAPE_PREFIX)
        else {
            continue;
        };
        let key = msg_key(*msg_id);
        if let Some(mut msg) = get_json::<_, Message>(engine, &key)?
            && msg.body == expected_unescaped
        {
            msg.body = pg_body.clone();
            batch_put_json(&mut batch, &key, &msg)?;
            updated += 1;
        }
    }
    batch.set(BODY_V8_MIGRATED_KEY.as_bytes(), b"1");
    commit_batch(engine, &batch)?;
    Ok(updated)
}

/// One-time seamless migration on `CustomDbStore::open` for pre-existing database files
/// written with the legacy `conv_unread_seqs:{conv}:{member}` index, replacing it with
/// the O(1) RLE inverted index (`conv_seq_runs:{conv}` + `conv_sender_seqs:{conv}:{sender}`).
///
/// Touches zero disk on empty or already-migrated databases.
pub(super) fn migrate_legacy_unread_index_if_needed(engine: &Engine) -> StorageResult<()> {
    let legacy_keys = engine.keys_with_prefix(b"conv_unread_seqs:");
    let needs_rebuild = !legacy_keys.is_empty()
        || (!engine.keys_with_prefix(b"msg:").is_empty()
            && engine.keys_with_prefix(b"conv_seq_runs:").is_empty());
    if !needs_rebuild {
        return Ok(());
    }

    let mut runs_by_conv: HashMap<Uuid, SeqRuns> = HashMap::new();
    let mut sender_runs: HashMap<(Uuid, Uuid), SeqRuns> = HashMap::new();

    for key in engine.keys_with_prefix(b"msg:") {
        let Some(bytes) = get_bytes(engine, &key)? else {
            continue;
        };
        let msg: Message = serde_json::from_slice(&bytes)?;
        runs_by_conv
            .entry(msg.conversation_id)
            .or_default()
            .insert(msg.seq);
        sender_runs
            .entry((msg.conversation_id, msg.sender_id))
            .or_default()
            .insert(msg.seq);
    }

    let mut batch = WriteBatch::new();
    for key in legacy_keys {
        batch.delete(key);
    }
    for (conv_id, runs) in runs_by_conv {
        if !runs.is_empty() {
            batch_put_json(&mut batch, &conv_seq_runs_key(conv_id), &runs)?;
        }
    }
    for ((conv_id, sender_id), mut runs) in sender_runs {
        let last_read_seq = get_json::<_, ReadCursor>(engine, &read_cursor_key(conv_id, sender_id))?
            .map(|c| c.last_read_seq)
            .unwrap_or(0);
        let visible_from_seq =
            get_json::<_, i64>(engine, &conv_member_visible_from_key(conv_id, sender_id))?
                .unwrap_or(0);
        runs.prune_le(last_read_seq.max(visible_from_seq));
        if !runs.is_empty() {
            batch_put_json(&mut batch, &conv_sender_seqs_key(conv_id, sender_id), &runs)?;
        }
    }
    commit_batch(engine, &batch)
}

pub(super) fn delete_expired_sessions(
    engine: &Engine,
    now: OffsetDateTime,
    idle_cutoff: Option<OffsetDateTime>,
) -> StorageResult<usize> {
    let entries = scan_prefix(engine, b"session:")?;
    if entries.is_empty() {
        return Ok(0);
    }
    let mut batch = WriteBatch::new();
    let mut removed = 0usize;
    for (key, bytes) in entries {
        let session: Session = serde_json::from_slice(&bytes)?;
        let abs_expired = session.expires_at.is_none_or(|exp| exp <= now);
        let idle_expired = idle_cutoff.is_some_and(|cutoff| session.last_seen_at <= cutoff);
        if abs_expired || idle_expired {
            batch.delete(key);
            removed += 1;
        }
    }
    commit_batch(engine, &batch)?;
    Ok(removed)
}

/// Rebuilds `conv_sender_seqs:{conv_id}:{member_id}` for messages sent by `member_id`
/// with `seq > effective_seq` when a member is added or re-added to a conversation with
/// existing visible history.
fn rebuild_sender_seqs_for_member(
    op: &mut OpBatch<'_, '_>,
    conv_id: Uuid,
    member_id: Uuid,
    effective_seq: i64,
    last_seq: i64,
) -> StorageResult<()> {
    let sender_key = conv_sender_seqs_key(conv_id, member_id);
    if last_seq <= effective_seq {
        if op.contains_raw(&sender_key) {
            op.delete(sender_key.to_vec());
        }
        return Ok(());
    }
    let mut runs = SeqRuns::default();
    let start_seq = effective_seq.max(0).saturating_add(1);
    for seq in start_seq..=last_seq {
        if let Some(msg) = message_at_seq(op, conv_id, seq)?
            && msg.sender_id == member_id
        {
            runs.insert(seq);
        }
    }
    if runs.is_empty() {
        if op.contains_raw(&sender_key) {
            op.delete(sender_key.to_vec());
        }
    } else {
        op.put_json(sender_key.to_vec(), &runs)?;
    }
    Ok(())
}

pub(super) fn put_conversation(
    op: &mut OpBatch<'_, '_>,
    mut conv: Conversation,
) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    // Never regress `last_seq`: an idempotent re-put of a conversation (e.g.
    // get-or-create racing with message writes) may carry a stale value.
    let c_key = conv_key(conv.id);
    let existing = get_json::<_, Conversation>(op, &c_key)?;
    let mut conv_changed = true;
    if let Some(ref prev) = existing {
        conv.last_seq = prev.last_seq.max(conv.last_seq);
        if *prev == conv {
            conv_changed = false;
        }
    } else if let Some(runs) = get_json::<_, SeqRuns>(op, &conv_seq_runs_key(conv.id))?
        && let Some(max_seq) = runs.max_seq()
    {
        conv.last_seq = conv.last_seq.max(max_seq);
    }
    if conv_changed {
        op.put_json(c_key.to_vec(), &conv)?;
    }

    if let Some(ref direct_key) = conv.direct_key {
        let dk = conv_direct_key(direct_key);
        if get_uuid(op, &dk)? != Some(conv.id) {
            op.set(dk, conv.id.to_string().into_bytes());
        }
    }
    for &member_id in &conv.members {
        op.append_unique(&user_convs_key(member_id), conv.id)?;
        // If this member was newly added (or re-added after removal) to an existing
        // conversation with prior history, rebuild their own-sender sequence index so
        // their past messages are never counted as unread.
        if let Some(ref prev) = existing
            && !prev.has_member(member_id)
            && conv.last_seq > 0
        {
            let last_read_seq =
                get_json::<_, ReadCursor>(op, &read_cursor_key(conv.id, member_id))?
                    .map(|c| c.last_read_seq)
                    .unwrap_or(0);
            let visible_from_seq =
                get_json::<_, i64>(op, &conv_member_visible_from_key(conv.id, member_id))?
                    .unwrap_or(0);
            rebuild_sender_seqs_for_member(
                op,
                conv.id,
                member_id,
                last_read_seq.max(visible_from_seq),
                conv.last_seq,
            )?;
        }
    }
    Ok(())
}

pub(super) fn add_conversation_member(
    op: &mut OpBatch<'_, '_>,
    mut conv: Conversation,
    added_user_id: Uuid,
    visible_from_seq: i64,
) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    let c_key = conv_key(conv.id);
    if let Some(existing) = get_json::<_, Conversation>(op, &c_key)? {
        conv.last_seq = existing.last_seq.max(conv.last_seq);
    }
    op.put_json(c_key.to_vec(), &conv)?;
    op.put_json(
        conv_member_visible_from_key(conv.id, added_user_id).to_vec(),
        &visible_from_seq,
    )?;
    op.put_json(
        read_cursor_key(conv.id, added_user_id).to_vec(),
        &ReadCursor {
            conversation_id: conv.id,
            user_id: added_user_id,
            last_read_seq: visible_from_seq,
        },
    )?;
    rebuild_sender_seqs_for_member(op, conv.id, added_user_id, visible_from_seq, conv.last_seq)?;

    if let Some(ref direct_key) = conv.direct_key {
        let dk = conv_direct_key(direct_key);
        if get_uuid(op, &dk)? != Some(conv.id) {
            op.set(dk, conv.id.to_string().into_bytes());
        }
    }
    for &member_id in &conv.members {
        op.append_unique(&user_convs_key(member_id), conv.id)?;
    }
    Ok(())
}

pub(super) fn put_member_visibility(
    op: &mut OpBatch<'_, '_>,
    vis: MemberVisibility,
) -> StorageResult<()> {
    op.put_json(
        conv_member_visible_from_key(vis.conversation_id, vis.user_id).to_vec(),
        &vis.visible_from_seq,
    )?;
    let sender_key = conv_sender_seqs_key(vis.conversation_id, vis.user_id);
    if let Some(mut runs) = get_json::<_, SeqRuns>(op, &sender_key)?
        && runs.prune_le(vis.visible_from_seq)
    {
        if runs.is_empty() {
            op.delete(sender_key.to_vec());
        } else {
            op.put_json(sender_key.to_vec(), &runs)?;
        }
    }
    Ok(())
}

pub(super) fn remove_conversation_member(
    op: &mut OpBatch<'_, '_>,
    mut conv: Conversation,
    removed_user_id: Uuid,
) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    let c_key = conv_key(conv.id);
    if let Some(existing) = get_json::<_, Conversation>(op, &c_key)? {
        conv.last_seq = existing.last_seq.max(conv.last_seq);
    }
    op.put_json(c_key.to_vec(), &conv)?;
    if let Some(ref direct_key) = conv.direct_key {
        let dk = conv_direct_key(direct_key);
        if get_uuid(op, &dk)? != Some(conv.id) {
            op.set(dk, conv.id.to_string().into_bytes());
        }
    }
    for &member_id in &conv.members {
        op.append_unique(&user_convs_key(member_id), conv.id)?;
    }
    op.remove_item(&user_convs_key(removed_user_id), &conv.id)?;
    let rc_key = read_cursor_key(conv.id, removed_user_id);
    if op.contains_raw(&rc_key) {
        op.delete(rc_key.to_vec());
    }
    let vis_key = conv_member_visible_from_key(conv.id, removed_user_id);
    if op.contains_raw(&vis_key) {
        op.delete(vis_key.to_vec());
    }
    let sender_key = conv_sender_seqs_key(conv.id, removed_user_id);
    if op.contains_raw(&sender_key) {
        op.delete(sender_key.to_vec());
    }
    Ok(())
}

pub(crate) fn get_conversation(
    engine: &Engine,
    id: Uuid,
) -> StorageResult<Option<Conversation>> {
    get_json(engine, &conv_key(id))
}

pub(crate) fn list_user_conversations(
    engine: &Engine,
    user_id: Uuid,
) -> StorageResult<Vec<Conversation>> {
    let conv_ids: Vec<Uuid> = get_json(engine, &user_convs_key(user_id))?.unwrap_or_default();
    let mut convs = Vec::with_capacity(conv_ids.len());
    for conv_id in conv_ids {
        if let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conv_id))? {
            convs.push(conv);
        }
    }
    convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(convs)
}

pub(crate) fn list_all_conversations(engine: &Engine) -> StorageResult<Vec<Conversation>> {
    let entries = scan_prefix(engine, b"conv:")?;
    let mut convs = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        convs.push(serde_json::from_slice::<Conversation>(&bytes)?);
    }
    convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(convs)
}

pub(super) fn put_message(op: &mut OpBatch<'_, '_>, mut msg: Message) -> StorageResult<()> {
    // Preserve an already-recorded delivery: a late/retried put of the original
    // (undelivered) message must not resurrect it in the undelivered queue.
    let m_key = msg_key(msg.id);
    if let Some(existing) = get_json::<_, Message>(op, &m_key)?
        && existing.delivered_at.is_some()
    {
        msg.delivered_at = existing.delivered_at;
    }

    let msg_id_bytes = msg.id.to_string().into_bytes();
    op.put_json(m_key.to_vec(), &msg)?;
    op.set(
        conv_msg_key(msg.conversation_id, msg.seq).to_vec(),
        msg_id_bytes.clone(),
    );

    if let Some(ref att) = msg.attachment {
        let max_seq_key = att_msg_max_seq_key(msg.conversation_id, att.id);
        let cur_max = get_json::<_, i64>(op, &max_seq_key)?;
        if cur_max.is_none_or(|cur| msg.seq > cur) {
            op.put_json(max_seq_key.to_vec(), &msg.seq)?;
        }
    }

    let c_key = conv_key(msg.conversation_id);
    let mut strictly_newest = false;
    if let Some(mut conv_val) = get_json::<_, Conversation>(op, &c_key)?
        && msg.seq > conv_val.last_seq
    {
        strictly_newest = true;
        conv_val.last_seq = msg.seq;
        op.put_json(c_key.to_vec(), &conv_val)?;
    }

    // Maintain O(1) pointer-based latest-message index (36-byte UUID string -> `msg:{id}`).
    // Fast path: when `msg.seq` strictly advanced `conv.last_seq`, skip reading the
    // previous message JSON payload completely.
    let latest_key = conv_latest_msg_key(msg.conversation_id);
    let should_update_latest = if strictly_newest {
        true
    } else {
        match get_uuid(op, &latest_key)? {
            Some(cur_id) if cur_id == msg.id => false,
            Some(cur_id) => match get_json::<_, Message>(op, &msg_key(cur_id))? {
                Some(cur_msg) => msg.seq >= cur_msg.seq,
                None => true,
            },
            None => true,
        }
    };
    if should_update_latest {
        op.set(latest_key.to_vec(), msg_id_bytes);
    }

    // O(1) inverted unread index (independent of group size M):
    // 1. Record `msg.seq` in the conversation's RLE sequence runs (`[(1, N)]` for contiguous history).
    // 2. Record `msg.seq` ONLY for the single sender (so `unread(u) = count_gt(runs, E_u) - count_gt(own_u, E_u)`).
    let runs_key = conv_seq_runs_key(msg.conversation_id);
    let mut conv_runs = get_json::<_, SeqRuns>(op, &runs_key)?.unwrap_or_default();
    if conv_runs.insert(msg.seq) {
        op.put_json(runs_key.to_vec(), &conv_runs)?;
    }

    let sender_last_read =
        get_json::<_, ReadCursor>(op, &read_cursor_key(msg.conversation_id, msg.sender_id))?
            .map(|c| c.last_read_seq)
            .unwrap_or(0);
    let sender_visible_from = get_json::<_, i64>(
        op,
        &conv_member_visible_from_key(msg.conversation_id, msg.sender_id),
    )?
    .unwrap_or(0);
    if msg.seq > sender_last_read.max(sender_visible_from) {
        let sender_key = conv_sender_seqs_key(msg.conversation_id, msg.sender_id);
        let mut own_runs = get_json::<_, SeqRuns>(op, &sender_key)?.unwrap_or_default();
        if own_runs.insert(msg.seq) {
            op.put_json(sender_key.to_vec(), &own_runs)?;
        }
    }

    if let Some(recipient_id) = msg.recipient_id
        && msg.delivered_at.is_none()
    {
        op.append_unique(&user_undelivered_key(recipient_id), msg.id)?;
    }

    Ok(())
}

pub(crate) fn get_message(engine: &Engine, id: Uuid) -> StorageResult<Option<Message>> {
    get_json(engine, &msg_key(id))
}

fn message_at_seq<R: KvReader>(
    store: &R,
    conversation_id: Uuid,
    seq: i64,
) -> StorageResult<Option<Message>> {
    let Some(msg_id) = get_uuid(store, &conv_msg_key(conversation_id, seq))? else {
        return Ok(None);
    };
    get_json::<_, Message>(store, &msg_key(msg_id))
}

fn list_messages_in_range(
    engine: &Engine,
    conversation_id: Uuid,
    min_exclusive_seq: i64,
    max_inclusive_seq: i64,
    limit: usize,
    reverse: bool,
) -> StorageResult<Vec<Message>> {
    let mut messages = Vec::new();
    if reverse {
        let mut seq = max_inclusive_seq;
        while seq > min_exclusive_seq && messages.len() < limit {
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)? {
                messages.push(msg);
            }
            seq -= 1;
        }
        messages.reverse();
    } else {
        let start_seq = min_exclusive_seq.saturating_add(1);
        for seq in start_seq..=max_inclusive_seq {
            if messages.len() >= limit {
                break;
            }
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)? {
                messages.push(msg);
            }
        }
    }
    Ok(messages)
}

pub(crate) fn list_messages(
    engine: &Engine,
    conversation_id: Uuid,
    after_seq: i64,
    limit: usize,
) -> StorageResult<Vec<Message>> {
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(Vec::new());
    };
    list_messages_in_range(engine, conversation_id, after_seq.max(0), conv.last_seq, limit, false)
}

pub(crate) fn list_messages_before(
    engine: &Engine,
    conversation_id: Uuid,
    before_seq: i64,
    limit: usize,
) -> StorageResult<Vec<Message>> {
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(Vec::new());
    };
    let end_seq = before_seq.saturating_sub(1).min(conv.last_seq);
    list_messages_in_range(engine, conversation_id, 0, end_seq, limit, true)
}

pub(crate) fn list_messages_for_user(
    engine: &Engine,
    conversation_id: Uuid,
    viewer_id: Uuid,
    after_seq: i64,
    limit: usize,
) -> StorageResult<Vec<Message>> {
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(Vec::new());
    };
    if !conv.has_member(viewer_id) {
        return Ok(Vec::new());
    }
    let visible_from_seq =
        get_json::<_, i64>(engine, &conv_member_visible_from_key(conversation_id, viewer_id))?
            .unwrap_or(0);
    let min_exclusive = after_seq.max(visible_from_seq).max(0);
    list_messages_in_range(engine, conversation_id, min_exclusive, conv.last_seq, limit, false)
}

pub(crate) fn list_messages_before_for_user(
    engine: &Engine,
    conversation_id: Uuid,
    viewer_id: Uuid,
    before_seq: i64,
    limit: usize,
) -> StorageResult<Vec<Message>> {
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(Vec::new());
    };
    if !conv.has_member(viewer_id) {
        return Ok(Vec::new());
    }
    let min_visible =
        get_json::<_, i64>(engine, &conv_member_visible_from_key(conversation_id, viewer_id))?
            .unwrap_or(0)
            .max(0);
    let end_seq = before_seq.saturating_sub(1).min(conv.last_seq);
    list_messages_in_range(engine, conversation_id, min_visible, end_seq, limit, true)
}

pub(crate) fn list_all_messages(engine: &Engine) -> StorageResult<Vec<Message>> {
    let entries = scan_prefix(engine, b"msg:")?;
    let mut messages = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        messages.push(serde_json::from_slice::<Message>(&bytes)?);
    }
    messages.sort_by(|a, b| {
        a.conversation_id
            .cmp(&b.conversation_id)
            .then(a.seq.cmp(&b.seq))
    });
    Ok(messages)
}

pub(crate) fn list_undelivered_messages(
    engine: &Engine,
    recipient_id: Uuid,
) -> StorageResult<Vec<Message>> {
    let msg_ids: Vec<Uuid> =
        get_json(engine, &user_undelivered_key(recipient_id))?.unwrap_or_default();
    let mut messages = Vec::with_capacity(msg_ids.len());
    for msg_id in msg_ids {
        if let Some(msg) = get_json::<_, Message>(engine, &msg_key(msg_id))?
            && msg.delivered_at.is_none()
        {
            messages.push(msg);
        }
    }
    messages.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then(a.seq.cmp(&b.seq))
            .then(a.id.cmp(&b.id))
    });
    Ok(messages)
}

pub(super) fn mark_message_delivered(
    op: &mut OpBatch<'_, '_>,
    message_id: Uuid,
    delivered_at: OffsetDateTime,
) -> StorageResult<Message> {
    let m_key = msg_key(message_id);
    let Some(mut msg) = get_json::<_, Message>(op, &m_key)? else {
        return Err(StorageError::NotFound(format!(
            "message '{message_id}' not found in custom db"
        )));
    };
    if msg.delivered_at.is_none() {
        msg.delivered_at = Some(delivered_at);
        op.put_json(m_key.to_vec(), &msg)?;
    }
    if let Some(recipient_id) = msg.recipient_id {
        op.remove_item(&user_undelivered_key(recipient_id), &msg.id)?;
    }
    Ok(msg)
}

pub(super) fn mark_message_delivered_direct(
    engine: &Engine,
    message_id: Uuid,
    delivered_at: OffsetDateTime,
) -> StorageResult<Message> {
    let mut group = GroupCommitBatch::new(engine);
    let mut op = group.begin_op();
    let msg = mark_message_delivered(&mut op, message_id, delivered_at)?;
    let local = op.into_local();
    group.absorb(local);
    group.commit()?;
    Ok(msg)
}

pub(super) fn mark_messages_delivered_batch(
    op: &mut OpBatch<'_, '_>,
    updates: &[(Uuid, OffsetDateTime)],
) -> StorageResult<Vec<Uuid>> {
    if updates.is_empty() {
        return Ok(Vec::new());
    }
    let mut missing = Vec::new();
    let mut removed_by_recipient: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    for &(message_id, delivered_at) in updates {
        let m_key = msg_key(message_id);
        let Some(mut msg) = get_json::<_, Message>(op, &m_key)? else {
            missing.push(message_id);
            continue;
        };
        if msg.delivered_at.is_none() {
            msg.delivered_at = Some(delivered_at);
            op.put_json(m_key.to_vec(), &msg)?;
        }
        if let Some(recipient_id) = msg.recipient_id {
            removed_by_recipient
                .entry(recipient_id)
                .or_default()
                .insert(msg.id);
        }
    }
    for (recipient_id, removed_ids) in removed_by_recipient {
        let key = user_undelivered_key(recipient_id);
        let mut items: Vec<Uuid> = get_json(op, &key)?.unwrap_or_default();
        let orig_len = items.len();
        items.retain(|id| !removed_ids.contains(id));
        if items.len() != orig_len {
            op.put_json(key.to_vec(), &items)?;
        }
    }
    Ok(missing)
}

pub(super) fn put_read_cursor(
    op: &mut OpBatch<'_, '_>,
    mut cursor: ReadCursor,
) -> StorageResult<()> {
    let Some(conv) = get_json::<_, Conversation>(op, &conv_key(cursor.conversation_id))? else {
        return Ok(());
    };
    if !conv.has_member(cursor.user_id) {
        return Ok(());
    }
    let key = read_cursor_key(cursor.conversation_id, cursor.user_id);
    let unchanged = if let Some(existing) = get_json::<_, ReadCursor>(op, &key)? {
        cursor.last_read_seq = existing.last_read_seq.max(cursor.last_read_seq);
        existing == cursor
    } else {
        false
    };
    if !unchanged {
        op.put_json(key.to_vec(), &cursor)?;
    }

    // Prune read sequences from the user's own-sender sequence runs so it stays bounded.
    let visible_from_seq = get_json::<_, i64>(
        op,
        &conv_member_visible_from_key(cursor.conversation_id, cursor.user_id),
    )?
    .unwrap_or(0);
    let effective_seq = cursor.last_read_seq.max(visible_from_seq);
    let sender_key = conv_sender_seqs_key(cursor.conversation_id, cursor.user_id);
    if let Some(mut runs) = get_json::<_, SeqRuns>(op, &sender_key)?
        && runs.prune_le(effective_seq)
    {
        if runs.is_empty() {
            op.delete(sender_key.to_vec());
        } else {
            op.put_json(sender_key.to_vec(), &runs)?;
        }
    }
    Ok(())
}

pub(crate) fn get_read_cursor(
    engine: &Engine,
    conversation_id: Uuid,
    user_id: Uuid,
) -> StorageResult<Option<ReadCursor>> {
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(None);
    };
    if !conv.has_member(user_id) {
        return Ok(None);
    }
    let last_read_seq =
        get_json::<_, ReadCursor>(engine, &read_cursor_key(conversation_id, user_id))?
            .map(|c| c.last_read_seq)
            .unwrap_or(0);
    Ok(Some(ReadCursor {
        conversation_id,
        user_id,
        last_read_seq,
    }))
}

pub(crate) fn list_all_read_cursors(engine: &Engine) -> StorageResult<Vec<ReadCursor>> {
    let convs = list_all_conversations(engine)?;
    let mut cursors = Vec::new();
    for conv in convs {
        for member_id in conv.members {
            let last_read_seq =
                get_json::<_, ReadCursor>(engine, &read_cursor_key(conv.id, member_id))?
                    .map(|c| c.last_read_seq)
                    .unwrap_or(0);
            cursors.push(ReadCursor {
                conversation_id: conv.id,
                user_id: member_id,
                last_read_seq,
            });
        }
    }
    cursors.sort_by(|a, b| {
        a.conversation_id
            .cmp(&b.conversation_id)
            .then(a.user_id.cmp(&b.user_id))
    });
    Ok(cursors)
}

pub(crate) fn get_member_visible_from_seq(
    engine: &Engine,
    conversation_id: Uuid,
    user_id: Uuid,
) -> StorageResult<Option<i64>> {
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(None);
    };
    if !conv.has_member(user_id) {
        return Ok(None);
    }
    let visible_from_seq =
        get_json::<_, i64>(engine, &conv_member_visible_from_key(conversation_id, user_id))?
            .unwrap_or(0);
    Ok(Some(visible_from_seq))
}

pub(crate) fn list_all_member_visibilities(
    engine: &Engine,
) -> StorageResult<Vec<MemberVisibility>> {
    let convs = list_all_conversations(engine)?;
    let mut visibilities = Vec::new();
    for conv in convs {
        for member_id in conv.members {
            let visible_from_seq =
                get_json::<_, i64>(engine, &conv_member_visible_from_key(conv.id, member_id))?
                    .unwrap_or(0);
            visibilities.push(MemberVisibility {
                conversation_id: conv.id,
                user_id: member_id,
                visible_from_seq,
            });
        }
    }
    visibilities.sort_by(|a, b| {
        a.conversation_id
            .cmp(&b.conversation_id)
            .then(a.user_id.cmp(&b.user_id))
    });
    Ok(visibilities)
}

pub(crate) fn get_attachment_max_message_seq(
    engine: &Engine,
    conversation_id: Uuid,
    attachment_id: Uuid,
) -> StorageResult<Option<i64>> {
    let seq = get_json::<_, i64>(
        engine,
        &att_msg_max_seq_key(conversation_id, attachment_id),
    )?;
    // Sentinel `0` indicates an uploaded attachment not yet linked to any message.
    Ok(seq.filter(|&s| s > 0))
}

pub(crate) fn list_user_conversation_summaries(
    engine: &Engine,
    user_id: Uuid,
) -> StorageResult<Vec<ConversationSummary>> {
    let convs = list_user_conversations(engine, user_id)?;
    let mut summaries = Vec::with_capacity(convs.len());
    for conv in convs {
        let last_read_seq =
            get_json::<_, ReadCursor>(engine, &read_cursor_key(conv.id, user_id))?
                .map(|c| c.last_read_seq)
                .unwrap_or(0);
        let visible_from_seq =
            get_json::<_, i64>(engine, &conv_member_visible_from_key(conv.id, user_id))?
                .unwrap_or(0);

        let last_message = match get_uuid(engine, &conv_latest_msg_key(conv.id))? {
            Some(msg_id) => get_json::<_, Message>(engine, &msg_key(msg_id))?,
            None if conv.last_seq > 0 => message_at_seq(engine, conv.id, conv.last_seq)?,
            None => None,
        }
        .filter(|m| m.seq > visible_from_seq);

        let effective_read_seq = last_read_seq.max(visible_from_seq);
        let unread_count = if effective_read_seq >= conv.last_seq {
            0
        } else {
            let total = get_json::<_, SeqRuns>(engine, &conv_seq_runs_key(conv.id))?
                .map(|r| r.count_gt(effective_read_seq))
                .unwrap_or(0);
            let own = get_json::<_, SeqRuns>(engine, &conv_sender_seqs_key(conv.id, user_id))?
                .map(|r| r.count_gt(effective_read_seq))
                .unwrap_or(0);
            (total - own).max(0)
        };

        summaries.push(ConversationSummary {
            conversation: conv,
            last_read_seq,
            unread_count,
            last_message,
        });
    }
    summaries.sort_by(|a, b| {
        let a_ts = a
            .last_message
            .as_ref()
            .map(|m| m.created_at)
            .unwrap_or(a.conversation.created_at);
        let b_ts = b
            .last_message
            .as_ref()
            .map(|m| m.created_at)
            .unwrap_or(b.conversation.created_at);
        b_ts.cmp(&a_ts).then(a.conversation.id.cmp(&b.conversation.id))
    });
    Ok(summaries)
}

pub(super) fn put_attachment(op: &mut OpBatch<'_, '_>, att: Attachment) -> StorageResult<()> {
    // Move raw binary image bytes directly without cloning (up to 10 MiB), paired with
    // JSON metadata and an O(1) `att_msg_max_seq` sentinel in one atomic batch.
    let att_id = att.meta.id;
    let conv_id = att.meta.conversation_id;
    op.put_json(att_meta_key(att_id).to_vec(), &att.meta)?;
    op.set(att_data_key(att_id).to_vec(), att.data);
    let max_seq_key = att_msg_max_seq_key(conv_id, att_id);
    if !op.contains_raw(&max_seq_key) {
        op.put_json(max_seq_key.to_vec(), &0i64)?;
    }
    Ok(())
}

pub(crate) fn get_attachment_meta(
    engine: &Engine,
    id: Uuid,
) -> StorageResult<Option<AttachmentMeta>> {
    get_json(engine, &att_meta_key(id))
}

pub(crate) fn get_attachment(
    engine: &Engine,
    id: Uuid,
) -> StorageResult<Option<Attachment>> {
    let Some(meta) = get_json::<_, AttachmentMeta>(engine, &att_meta_key(id))? else {
        return Ok(None);
    };
    let Some(data) = get_bytes(engine, &att_data_key(id))? else {
        return Err(StorageError::CustomDb(format!(
            "attachment '{id}' metadata exists but raw bytes are missing"
        )));
    };
    Ok(Some(Attachment { meta, data }))
}

pub(crate) fn get_attachment_for_user(
    engine: &Engine,
    attachment_id: Uuid,
    user_id: Uuid,
    if_none_match: Option<&crate::storage::IfNoneMatch>,
) -> StorageResult<AttachmentAccess> {
    let Some(meta) = get_json::<_, AttachmentMeta>(engine, &att_meta_key(attachment_id))? else {
        return Ok(AttachmentAccess::NotFound);
    };
    let Some(conv) = get_json::<_, Conversation>(engine, &conv_key(meta.conversation_id))? else {
        return Ok(AttachmentAccess::NotMember);
    };
    if !conv.has_member(user_id) {
        return Ok(AttachmentAccess::NotMember);
    }
    let visible_from_seq = get_json::<_, i64>(
        engine,
        &conv_member_visible_from_key(meta.conversation_id, user_id),
    )?
    .unwrap_or(0);
    let max_seq = get_attachment_max_message_seq(engine, meta.conversation_id, attachment_id)?;
    match max_seq {
        Some(msg_seq) if msg_seq <= visible_from_seq => return Ok(AttachmentAccess::BeforeJoin),
        None if meta.uploader_id != user_id => return Ok(AttachmentAccess::UnlinkedForbidden),
        _ => {}
    }
    if if_none_match.is_some_and(|m| m.matches(&meta.sha256)) {
        return Ok(AttachmentAccess::NotModified(meta));
    }
    let Some(data) = get_bytes(engine, &att_data_key(attachment_id))? else {
        return Err(StorageError::CustomDb(format!(
            "attachment '{attachment_id}' metadata exists but raw bytes are missing"
        )));
    };
    Ok(AttachmentAccess::Authorized(Attachment { meta, data }))
}

pub(crate) fn list_all_attachment_metas(
    engine: &Engine,
) -> StorageResult<Vec<AttachmentMeta>> {
    let entries = scan_prefix(engine, b"att_meta:")?;
    let mut metas = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        metas.push(serde_json::from_slice::<AttachmentMeta>(&bytes)?);
    }
    metas.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(metas)
}

pub(super) fn update_message_body(
    op: &mut OpBatch<'_, '_>,
    message_id: Uuid,
    new_body: &str,
) -> StorageResult<()> {
    let key = msg_key(message_id);
    let Some(mut msg) = get_json::<_, Message>(op, &key)? else {
        return Err(StorageError::NotFound(format!(
            "message '{message_id}' not found in custom db during re-encryption"
        )));
    };
    if msg.body == new_body {
        return Ok(());
    }
    msg.body = new_body.to_string();
    op.put_json(key.to_vec(), &msg)
}

pub(super) fn update_attachment_data(
    op: &mut OpBatch<'_, '_>,
    attachment_id: Uuid,
    new_data: Vec<u8>,
) -> StorageResult<()> {
    let meta_key = att_meta_key(attachment_id);
    if !op.contains_raw(&meta_key) {
        return Err(StorageError::NotFound(format!(
            "attachment '{attachment_id}' not found in custom db during re-encryption"
        )));
    }
    op.set(att_data_key(attachment_id).to_vec(), new_data);
    Ok(())
}

/// Scans `msg:*` keys one-by-one in `db-engine` (without buffering all messages in RAM)
/// and returns message IDs whose stored body does not yet start with `active_prefix`.
pub(crate) fn list_unrotated_message_ids(
    engine: &Engine,
    active_prefix: &str,
) -> StorageResult<Vec<Uuid>> {
    let keys = engine.keys_with_prefix(b"msg:");
    let mut ids = Vec::new();
    for key in keys {
        let Some(bytes) = get_bytes(engine, &key)? else {
            continue;
        };
        let msg: Message = serde_json::from_slice(&bytes)?;
        if !msg.body.starts_with(active_prefix) {
            ids.push(msg.id);
        }
    }
    ids.sort();
    Ok(ids)
}

/// Scans `att_data:*` keys one-by-one in `db-engine` (without loading all blobs
/// into RAM concurrently) and returns attachment IDs whose stored payload does
/// not yet start with `active_prefix`.
pub(crate) fn list_unrotated_attachment_ids(
    engine: &Engine,
    active_prefix: &[u8],
) -> StorageResult<Vec<Uuid>> {
    let keys = engine.keys_with_prefix(b"att_data:");
    let mut ids = Vec::new();
    for key in keys {
        let key_str = std::str::from_utf8(&key)
            .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 att_data key: {e}")))?;
        let Some(id_str) = key_str.strip_prefix("att_data:") else {
            continue;
        };
        let att_id = Uuid::parse_str(id_str)
            .map_err(|e| StorageError::CustomDb(format!("invalid UUID in '{key_str}': {e}")))?;
        if let Some(bytes) = get_bytes(engine, &key)?
            && !bytes.starts_with(active_prefix)
        {
            ids.push(att_id);
        }
    }
    ids.sort();
    Ok(ids)
}

/// Deletes an orphaned `msg:*` record and all of its secondary index entries
/// (`conv_msg`, `conv_latest_msg`, `conv_seq_runs`, `conv_sender_seqs`, `user_undelivered`)
/// in a single atomic `WriteBatch` when the row no longer exists in authoritative PostgreSQL.
pub(crate) fn delete_orphan_message(engine: &Engine, message_id: Uuid) -> StorageResult<()> {
    let key = msg_key(message_id);
    let mut batch = WriteBatch::new();
    if let Some(msg) = get_json::<_, Message>(engine, &key)? {
        let cm_key = conv_msg_key(msg.conversation_id, msg.seq);
        if get_uuid(engine, &cm_key)? == Some(message_id) {
            batch.delete(cm_key.to_vec());
        }

        // Update or clear `conv_latest_msg:{conv}` if it pointed to this orphan.
        // Note: `conv_msg:{conv}:{seq}` uses unpadded decimal `seq`, so we compare
        // numerically across all remaining keys rather than relying on byte order.
        let latest_key = conv_latest_msg_key(msg.conversation_id);
        if get_uuid(engine, &latest_key)? == Some(message_id) {
            let prefix = format!("conv_msg:{}:", msg.conversation_id);
            let remaining_keys = engine.keys_with_prefix(prefix.as_bytes());
            let mut best: Option<(i64, Uuid)> = None;
            for k_bytes in remaining_keys {
                let Ok(k_str) = std::str::from_utf8(&k_bytes) else {
                    continue;
                };
                let Some(seq) = k_str
                    .strip_prefix(&prefix)
                    .and_then(|s| s.parse::<i64>().ok())
                else {
                    continue;
                };
                if seq == msg.seq {
                    continue;
                }
                if best.is_some_and(|(best_seq, _)| seq <= best_seq) {
                    continue;
                }
                if let Some(candidate_id) = get_uuid(engine, &k_bytes)?
                    && candidate_id != message_id
                {
                    best = Some((seq, candidate_id));
                }
            }
            if let Some((_, prev_id)) = best {
                batch.set(latest_key.to_vec(), prev_id.to_string().into_bytes());
            } else {
                batch.delete(latest_key.to_vec());
            }
        }

        // Remove `msg.seq` from O(1) inverted unread indexes.
        let runs_key = conv_seq_runs_key(msg.conversation_id);
        if let Some(mut runs) = get_json::<_, SeqRuns>(engine, &runs_key)?
            && runs.remove(msg.seq)
        {
            if runs.is_empty() {
                batch.delete(runs_key.to_vec());
            } else {
                batch_put_json(&mut batch, &runs_key, &runs)?;
            }
        }
        let sender_key = conv_sender_seqs_key(msg.conversation_id, msg.sender_id);
        if let Some(mut runs) = get_json::<_, SeqRuns>(engine, &sender_key)?
            && runs.remove(msg.seq)
        {
            if runs.is_empty() {
                batch.delete(sender_key.to_vec());
            } else {
                batch_put_json(&mut batch, &sender_key, &runs)?;
            }
        }

        if let Some(recipient_id) = msg.recipient_id {
            batch_remove_item(
                engine,
                &mut batch,
                &user_undelivered_key(recipient_id),
                &message_id,
            )?;
        }
    }
    batch.delete(key.to_vec());
    commit_batch(engine, &batch)
}

/// Deletes an orphaned `att_data:*` / `att_meta:*` record that no longer exists in
/// authoritative PostgreSQL.
pub(crate) fn delete_orphan_attachment(engine: &Engine, attachment_id: Uuid) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch.delete(att_data_key(attachment_id).to_vec());
    batch.delete(att_meta_key(attachment_id).to_vec());
    commit_batch(engine, &batch)
}
