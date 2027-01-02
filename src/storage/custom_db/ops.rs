use super::*;

pub(super) fn put_user(engine: &Engine, user: &User) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &user_key(user.id), user)?;
    batch.set(
        user_by_name_key(&user.username).into_bytes(),
        user.id.to_string().into_bytes(),
    );
    commit_batch(engine, &batch)
}

pub(super) fn put_user_credentials(
    engine: &Engine,
    creds: &UserCredentials,
) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &user_key(creds.user.id), creds)?;
    batch.set(
        user_by_name_key(&creds.user.username).into_bytes(),
        creds.user.id.to_string().into_bytes(),
    );
    commit_batch(engine, &batch)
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

pub(super) fn put_session(engine: &Engine, session: &Session) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &session_key(&session.token), session)?;
    commit_batch(engine, &batch)
}

pub(crate) fn get_session(engine: &Engine, token: &str) -> StorageResult<Option<Session>> {
    get_json(engine, &session_key(token))
}

pub(super) fn delete_session(engine: &Engine, token: &str) -> StorageResult<()> {
    let key = session_key(token);
    if !engine.contains_key(key.as_bytes()) {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    batch.delete(key.into_bytes());
    commit_batch(engine, &batch)
}

pub(super) fn delete_sessions(engine: &Engine, tokens: &[String]) -> StorageResult<()> {
    if tokens.is_empty() {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    let mut any = false;
    for token in tokens {
        let key = session_key(token);
        if engine.contains_key(key.as_bytes()) {
            batch.delete(key.into_bytes());
            any = true;
        }
    }
    if !any {
        return Ok(());
    }
    commit_batch(engine, &batch)
}

pub(super) fn change_password(
    engine: &Engine,
    user_id: Uuid,
    password_hash: &str,
    deleted_tokens: &[String],
    new_session: Option<&Session>,
) -> StorageResult<()> {
    let Some(mut creds) = get_json::<UserCredentials>(engine, &user_key(user_id))? else {
        return Err(StorageError::NotFound(format!(
            "user {user_id} missing in custom db during change_password"
        )));
    };
    creds.password_hash = Some(password_hash.to_string());

    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &user_key(creds.user.id), &creds)?;
    batch.set(
        user_by_name_key(&creds.user.username).into_bytes(),
        creds.user.id.to_string().into_bytes(),
    );
    for token in deleted_tokens {
        let key = session_key(token);
        if engine.contains_key(key.as_bytes()) {
            batch.delete(key.into_bytes());
        }
    }
    if let Some(session) = new_session {
        batch_put_json(&mut batch, &session_key(&session.token), session)?;
    }
    commit_batch(engine, &batch)
}

pub(super) fn touch_session(
    engine: &Engine,
    token: &str,
    last_seen_at: OffsetDateTime,
) -> StorageResult<bool> {
    let key = session_key(token);
    let Some(mut session) = get_json::<Session>(engine, &key)? else {
        return Err(StorageError::NotFound(
            "session missing in custom db during touch_session".into(),
        ));
    };
    if session.last_seen_at >= last_seen_at {
        return Ok(false);
    }
    session.last_seen_at = last_seen_at;
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &key, &session)?;
    commit_batch(engine, &batch)?;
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
        if let Some(mut msg) = get_json::<Message>(engine, &key)?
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

pub(super) fn put_conversation(engine: &Engine, mut conv: Conversation) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    // Never regress `last_seq` or `current_e2ee_epoch`: an idempotent re-put of a
    // conversation (e.g. get-or-create racing with message or epoch writes) may
    // carry a stale value.
    let mut batch = WriteBatch::new();
    let mut conv_changed = true;
    if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
        conv.last_seq = existing.last_seq.max(conv.last_seq);
        conv.current_e2ee_epoch = existing.current_e2ee_epoch.max(conv.current_e2ee_epoch);
        if existing == conv {
            conv_changed = false;
        }
    }
    if conv_changed {
        batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
    }
    stage_index_conversation(engine, &mut batch, &conv, None)?;
    commit_batch(engine, &batch)
}

pub(super) fn add_conversation_member(
    engine: &Engine,
    mut conv: Conversation,
    added_user_id: Uuid,
    visible_from_seq: i64,
    min_e2ee_epoch: i32,
) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
        conv.last_seq = existing.last_seq.max(conv.last_seq);
        conv.current_e2ee_epoch = existing.current_e2ee_epoch.max(conv.current_e2ee_epoch);
    }
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
    batch_put_json(
        &mut batch,
        &conv_member_visible_from_key(conv.id, added_user_id),
        &visible_from_seq,
    )?;
    let min_epoch_key = conv_member_min_e2ee_epoch_key(conv.id, added_user_id);
    if min_e2ee_epoch > 1 {
        batch_put_json(&mut batch, &min_epoch_key, &min_e2ee_epoch)?;
    } else if engine.contains_key(min_epoch_key.as_bytes()) {
        batch.delete(min_epoch_key.into_bytes());
    }
    batch_put_json(
        &mut batch,
        &read_cursor_key(conv.id, added_user_id),
        &ReadCursor {
            conversation_id: conv.id,
            user_id: added_user_id,
            last_read_seq: visible_from_seq,
        },
    )?;
    let mut unread_seqs = Vec::new();
    let start_seq = visible_from_seq.max(0).saturating_add(1);
    for seq in start_seq..=conv.last_seq {
        if let Some(msg) = message_at_seq(engine, conv.id, seq)?
            && msg.sender_id != added_user_id
        {
            unread_seqs.push(seq);
        }
    }
    batch_put_json(
        &mut batch,
        &conv_unread_seqs_key(conv.id, added_user_id),
        &unread_seqs,
    )?;
    stage_index_conversation(engine, &mut batch, &conv, Some(added_user_id))?;
    commit_batch(engine, &batch)
}

pub(super) fn put_member_visibility(
    engine: &Engine,
    vis: MemberVisibility,
) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch_put_json(
        &mut batch,
        &conv_member_visible_from_key(vis.conversation_id, vis.user_id),
        &vis.visible_from_seq,
    )?;
    let min_epoch_key = conv_member_min_e2ee_epoch_key(vis.conversation_id, vis.user_id);
    if vis.min_e2ee_epoch > 1 {
        batch_put_json(&mut batch, &min_epoch_key, &vis.min_e2ee_epoch)?;
    } else if engine.contains_key(min_epoch_key.as_bytes()) {
        batch.delete(min_epoch_key.into_bytes());
    }
    let unread_key = conv_unread_seqs_key(vis.conversation_id, vis.user_id);
    if let Some(mut seqs) = get_json::<Vec<i64>>(engine, &unread_key)? {
        let before = seqs.len();
        seqs.retain(|&s| s > vis.visible_from_seq);
        if seqs.len() != before {
            batch_put_json(&mut batch, &unread_key, &seqs)?;
        }
    }
    commit_batch(engine, &batch)
}

pub(super) fn remove_conversation_member(
    engine: &Engine,
    mut conv: Conversation,
    removed_user_id: Uuid,
    purged_envelopes: &[(i32, Uuid)],
) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
        conv.last_seq = existing.last_seq.max(conv.last_seq);
        conv.current_e2ee_epoch = existing.current_e2ee_epoch.max(conv.current_e2ee_epoch);
    }
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
    stage_index_conversation(engine, &mut batch, &conv, None)?;
    batch_remove_item(engine, &mut batch, &user_convs_key(removed_user_id), &conv.id)?;
    let rc_key = read_cursor_key(conv.id, removed_user_id);
    if engine.contains_key(rc_key.as_bytes()) {
        batch.delete(rc_key.into_bytes());
    }
    let vis_key = conv_member_visible_from_key(conv.id, removed_user_id);
    if engine.contains_key(vis_key.as_bytes()) {
        batch.delete(vis_key.into_bytes());
    }
    let min_epoch_key = conv_member_min_e2ee_epoch_key(conv.id, removed_user_id);
    if engine.contains_key(min_epoch_key.as_bytes()) {
        batch.delete(min_epoch_key.into_bytes());
    }
    let unread_key = conv_unread_seqs_key(conv.id, removed_user_id);
    if engine.contains_key(unread_key.as_bytes()) {
        batch.delete(unread_key.into_bytes());
    }
    for &(epoch, target_device_id) in purged_envelopes {
        let env_key = e2ee_env_key(conv.id, epoch, target_device_id);
        if engine.contains_key(env_key.as_bytes()) {
            batch.delete(env_key.into_bytes());
        }
    }
    commit_batch(engine, &batch)
}

fn stage_index_conversation(
    engine: &Engine,
    batch: &mut WriteBatch,
    conv: &Conversation,
    skip_unread_for_member: Option<Uuid>,
) -> StorageResult<()> {
    if let Some(ref direct_key) = conv.direct_key {
        let key = conv_direct_key(direct_key);
        if get_uuid(engine, &key)? != Some(conv.id) {
            batch.set(key.into_bytes(), conv.id.to_string().into_bytes());
        }
    }
    for &member_id in &conv.members {
        batch_append_unique(engine, batch, &user_convs_key(member_id), conv.id)?;
        if skip_unread_for_member == Some(member_id) {
            continue;
        }
        let unread_key = conv_unread_seqs_key(conv.id, member_id);
        if !engine.contains_key(unread_key.as_bytes()) {
            let last_read_seq =
                get_json::<ReadCursor>(engine, &read_cursor_key(conv.id, member_id))?
                    .map(|c| c.last_read_seq)
                    .unwrap_or(0);
            let visible_from_seq =
                get_json::<i64>(engine, &conv_member_visible_from_key(conv.id, member_id))?
                    .unwrap_or(0);
            let mut unread_seqs = Vec::new();
            let start_seq = last_read_seq.max(visible_from_seq).max(0).saturating_add(1);
            for seq in start_seq..=conv.last_seq {
                if let Some(msg) = message_at_seq(engine, conv.id, seq)?
                    && msg.sender_id != member_id
                {
                    unread_seqs.push(seq);
                }
            }
            batch_put_json(batch, &unread_key, &unread_seqs)?;
        }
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
        if let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? {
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

pub(super) fn put_message(engine: &Engine, mut msg: Message) -> StorageResult<()> {
    // Preserve an already-recorded delivery: a late/retried put of the original
    // (undelivered) message must not resurrect it in the undelivered queue.
    if let Some(existing) = get_json::<Message>(engine, &msg_key(msg.id))?
        && existing.delivered_at.is_some()
    {
        msg.delivered_at = existing.delivered_at;
    }

    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &msg_key(msg.id), &msg)?;
    batch.set(
        conv_msg_key(msg.conversation_id, msg.seq).into_bytes(),
        msg.id.to_string().into_bytes(),
    );

    if let Some(ref att) = msg.attachment {
        let max_seq_key = att_msg_max_seq_key(msg.conversation_id, att.id);
        let cur_max = get_json::<i64>(engine, &max_seq_key)?;
        if cur_max.is_none_or(|cur| msg.seq > cur) {
            batch_put_json(&mut batch, &max_seq_key, &msg.seq)?;
        }
    }

    let conv = get_json::<Conversation>(engine, &conv_key(msg.conversation_id))?;
    if let Some(mut conv_val) = conv.clone()
        && msg.seq > conv_val.last_seq
    {
        conv_val.last_seq = msg.seq;
        batch_put_json(&mut batch, &conv_key(conv_val.id), &conv_val)?;
    }

    // Maintain O(1) pointer-based latest-message index (36-byte UUID string -> `msg:{id}`).
    let latest_key = conv_latest_msg_key(msg.conversation_id);
    let should_update_latest = match get_uuid(engine, &latest_key)? {
        Some(cur_id) if cur_id == msg.id => false,
        Some(cur_id) => match get_json::<Message>(engine, &msg_key(cur_id))? {
            Some(cur_msg) => msg.seq >= cur_msg.seq,
            None => true,
        },
        None => true,
    };
    if should_update_latest {
        batch.set(latest_key.into_bytes(), msg.id.to_string().into_bytes());
    }

    // Maintain O(1) per-member unread sequence list for non-sender members.
    let recipients: Vec<Uuid> = match conv {
        Some(c) => c
            .members
            .into_iter()
            .filter(|&member_id| member_id != msg.sender_id)
            .collect(),
        None => msg
            .recipient_id
            .into_iter()
            .filter(|&r| r != msg.sender_id)
            .collect(),
    };
    for member_id in recipients {
        let last_read_seq =
            get_json::<ReadCursor>(engine, &read_cursor_key(msg.conversation_id, member_id))?
                .map(|c| c.last_read_seq)
                .unwrap_or(0);
        let visible_from_seq = get_json::<i64>(
            engine,
            &conv_member_visible_from_key(msg.conversation_id, member_id),
        )?
        .unwrap_or(0);
        if msg.seq > last_read_seq.max(visible_from_seq) {
            let unread_key = conv_unread_seqs_key(msg.conversation_id, member_id);
            let mut seqs: Vec<i64> = get_json(engine, &unread_key)?.unwrap_or_default();
            if let Err(pos) = seqs.binary_search(&msg.seq) {
                seqs.insert(pos, msg.seq);
                batch_put_json(&mut batch, &unread_key, &seqs)?;
            }
        }
    }

    if let Some(recipient_id) = msg.recipient_id
        && msg.delivered_at.is_none()
    {
        batch_append_unique(engine, &mut batch, &user_undelivered_key(recipient_id), msg.id)?;
    }

    commit_batch(engine, &batch)
}

pub(crate) fn get_message(engine: &Engine, id: Uuid) -> StorageResult<Option<Message>> {
    get_json(engine, &msg_key(id))
}

fn message_at_seq(
    engine: &Engine,
    conversation_id: Uuid,
    seq: i64,
) -> StorageResult<Option<Message>> {
    let Some(msg_id) = get_uuid(engine, &conv_msg_key(conversation_id, seq))? else {
        return Ok(None);
    };
    get_json::<Message>(engine, &msg_key(msg_id))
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
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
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
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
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
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(Vec::new());
    };
    if !conv.has_member(viewer_id) {
        return Ok(Vec::new());
    }
    let visible_from_seq =
        get_json::<i64>(engine, &conv_member_visible_from_key(conversation_id, viewer_id))?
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
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(Vec::new());
    };
    if !conv.has_member(viewer_id) {
        return Ok(Vec::new());
    }
    let min_visible =
        get_json::<i64>(engine, &conv_member_visible_from_key(conversation_id, viewer_id))?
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
        if let Some(msg) = get_json::<Message>(engine, &msg_key(msg_id))?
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
    engine: &Engine,
    message_id: Uuid,
    delivered_at: OffsetDateTime,
) -> StorageResult<Message> {
    let Some(mut msg) = get_json::<Message>(engine, &msg_key(message_id))? else {
        return Err(StorageError::NotFound(format!(
            "message '{message_id}' not found in custom db"
        )));
    };
    let mut batch = WriteBatch::new();
    if msg.delivered_at.is_none() {
        msg.delivered_at = Some(delivered_at);
        batch_put_json(&mut batch, &msg_key(msg.id), &msg)?;
    }
    if let Some(recipient_id) = msg.recipient_id {
        batch_remove_item(engine, &mut batch, &user_undelivered_key(recipient_id), &msg.id)?;
    }
    commit_batch(engine, &batch)?;
    Ok(msg)
}

pub(super) fn put_read_cursor(engine: &Engine, mut cursor: ReadCursor) -> StorageResult<()> {
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(cursor.conversation_id))?
    else {
        return Ok(());
    };
    if !conv.has_member(cursor.user_id) {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    let key = read_cursor_key(cursor.conversation_id, cursor.user_id);
    let unchanged = if let Some(existing) = get_json::<ReadCursor>(engine, &key)? {
        cursor.last_read_seq = existing.last_read_seq.max(cursor.last_read_seq);
        existing == cursor
    } else {
        false
    };
    if !unchanged {
        batch_put_json(&mut batch, &key, &cursor)?;
    }

    // Prune newly read sequence numbers from the per-member unread index.
    let visible_from_seq = get_json::<i64>(
        engine,
        &conv_member_visible_from_key(cursor.conversation_id, cursor.user_id),
    )?
    .unwrap_or(0);
    let effective_seq = cursor.last_read_seq.max(visible_from_seq);
    let unread_key = conv_unread_seqs_key(cursor.conversation_id, cursor.user_id);
    if let Some(mut seqs) = get_json::<Vec<i64>>(engine, &unread_key)? {
        let before = seqs.len();
        seqs.retain(|&s| s > effective_seq);
        if seqs.len() != before {
            batch_put_json(&mut batch, &unread_key, &seqs)?;
        }
    }
    commit_batch(engine, &batch)
}

pub(crate) fn get_read_cursor(
    engine: &Engine,
    conversation_id: Uuid,
    user_id: Uuid,
) -> StorageResult<Option<ReadCursor>> {
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(None);
    };
    if !conv.has_member(user_id) {
        return Ok(None);
    }
    let last_read_seq =
        get_json::<ReadCursor>(engine, &read_cursor_key(conversation_id, user_id))?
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
                get_json::<ReadCursor>(engine, &read_cursor_key(conv.id, member_id))?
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
    let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
        return Ok(None);
    };
    if !conv.has_member(user_id) {
        return Ok(None);
    }
    let visible_from_seq =
        get_json::<i64>(engine, &conv_member_visible_from_key(conversation_id, user_id))?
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
                get_json::<i64>(engine, &conv_member_visible_from_key(conv.id, member_id))?
                    .unwrap_or(0);
            let min_e2ee_epoch =
                get_json::<i32>(engine, &conv_member_min_e2ee_epoch_key(conv.id, member_id))?
                    .unwrap_or(1);
            visibilities.push(MemberVisibility {
                conversation_id: conv.id,
                user_id: member_id,
                visible_from_seq,
                min_e2ee_epoch,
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
    let seq = get_json::<i64>(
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
            get_json::<ReadCursor>(engine, &read_cursor_key(conv.id, user_id))?
                .map(|c| c.last_read_seq)
                .unwrap_or(0);
        let visible_from_seq =
            get_json::<i64>(engine, &conv_member_visible_from_key(conv.id, user_id))?
                .unwrap_or(0);

        let last_message = match get_uuid(engine, &conv_latest_msg_key(conv.id))? {
            Some(msg_id) => get_json::<Message>(engine, &msg_key(msg_id))?,
            None if conv.last_seq > 0 => message_at_seq(engine, conv.id, conv.last_seq)?,
            None => None,
        }
        .filter(|m| m.seq > visible_from_seq);

        let effective_read_seq = last_read_seq.max(visible_from_seq);
        let unread_count = get_json::<Vec<i64>>(engine, &conv_unread_seqs_key(conv.id, user_id))?
            .map(|seqs| seqs.iter().filter(|&&s| s > effective_read_seq).count() as i64)
            .unwrap_or(0);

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

pub(super) fn put_attachment(engine: &Engine, att: &Attachment) -> StorageResult<()> {
    // Store raw binary image bytes losslessly without JSON/base64 overhead,
    // paired with JSON metadata and an O(1) `att_msg_max_seq` sentinel in one batch.
    let mut batch = WriteBatch::new();
    batch.set(att_data_key(att.meta.id).into_bytes(), att.data.clone());
    batch_put_json(&mut batch, &att_meta_key(att.meta.id), &att.meta)?;
    // Seed sentinel `0` ("uploaded, not yet linked to any message") if absent so
    // `get_attachment_max_message_seq` resolves unattached uploads in O(1).
    // `ops::put_message` overwrites `0` with the positive `msg.seq` once linked.
    let max_seq_key = att_msg_max_seq_key(att.meta.conversation_id, att.meta.id);
    if !engine.contains_key(max_seq_key.as_bytes()) {
        batch_put_json(&mut batch, &max_seq_key, &0i64)?;
    }
    commit_batch(engine, &batch)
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
    let Some(meta) = get_json::<AttachmentMeta>(engine, &att_meta_key(id))? else {
        return Ok(None);
    };
    let Some(data) = get_bytes(engine, &att_data_key(id))? else {
        return Err(StorageError::CustomDb(format!(
            "attachment '{id}' metadata exists but raw bytes are missing"
        )));
    };
    Ok(Some(Attachment { meta, data }))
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
    engine: &Engine,
    message_id: Uuid,
    new_body: &str,
) -> StorageResult<()> {
    let key = msg_key(message_id);
    let Some(mut msg) = get_json::<Message>(engine, &key)? else {
        return Err(StorageError::NotFound(format!(
            "message '{message_id}' not found in custom db during re-encryption"
        )));
    };
    if msg.body == new_body {
        return Ok(());
    }
    msg.body = new_body.to_string();
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &key, &msg)?;
    commit_batch(engine, &batch)
}

pub(super) fn update_attachment_data(
    engine: &Engine,
    attachment_id: Uuid,
    new_data: Vec<u8>,
) -> StorageResult<()> {
    let meta_key = att_meta_key(attachment_id);
    if !engine.contains_key(meta_key.as_bytes()) {
        return Err(StorageError::NotFound(format!(
            "attachment '{attachment_id}' not found in custom db during re-encryption"
        )));
    }
    let mut batch = WriteBatch::new();
    batch.set(att_data_key(attachment_id).into_bytes(), new_data);
    commit_batch(engine, &batch)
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
        let key_str = std::str::from_utf8(&key)
            .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 msg key: {e}")))?;
        let Some(bytes) = get_bytes(engine, key_str)? else {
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
        if let Some(bytes) = get_bytes(engine, key_str)?
            && !bytes.starts_with(active_prefix)
        {
            ids.push(att_id);
        }
    }
    ids.sort();
    Ok(ids)
}

/// Deletes an orphaned `msg:*` record and all of its secondary index entries
/// (`conv_msg`, `conv_latest_msg`, `conv_unread_seqs`, `user_undelivered`) in a single
/// atomic `WriteBatch` when the row no longer exists in authoritative PostgreSQL.
pub(crate) fn delete_orphan_message(engine: &Engine, message_id: Uuid) -> StorageResult<()> {
    let key = msg_key(message_id);
    let mut batch = WriteBatch::new();
    if let Some(msg) = get_json::<Message>(engine, &key)? {
        let cm_key = conv_msg_key(msg.conversation_id, msg.seq);
        if get_uuid(engine, &cm_key)? == Some(message_id) {
            batch.delete(cm_key.into_bytes());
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
                if let Some(candidate_id) = get_uuid(engine, k_str)?
                    && candidate_id != message_id
                {
                    best = Some((seq, candidate_id));
                }
            }
            if let Some((_, prev_id)) = best {
                batch.set(latest_key.into_bytes(), prev_id.to_string().into_bytes());
            } else {
                batch.delete(latest_key.into_bytes());
            }
        }

        // Remove `msg.seq` from `conv_unread_seqs:{conv}:{member}` for any affected members.
        let mut affected_members: Vec<Uuid> =
            if let Some(conv) = get_json::<Conversation>(engine, &conv_key(msg.conversation_id))? {
                conv.members
            } else {
                Vec::new()
            };
        if let Some(rid) = msg.recipient_id
            && !affected_members.contains(&rid)
        {
            affected_members.push(rid);
        }
        for member_id in affected_members {
            let unread_key = conv_unread_seqs_key(msg.conversation_id, member_id);
            if let Some(mut seqs) = get_json::<Vec<i64>>(engine, &unread_key)?
                && let Ok(pos) = seqs.binary_search(&msg.seq)
            {
                seqs.remove(pos);
                if seqs.is_empty() {
                    batch.delete(unread_key.into_bytes());
                } else {
                    batch_put_json(&mut batch, &unread_key, &seqs)?;
                }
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
    batch.delete(key.into_bytes());
    commit_batch(engine, &batch)
}

/// Deletes an orphaned `att_data:*` / `att_meta:*` record that no longer exists in
/// authoritative PostgreSQL.
pub(crate) fn delete_orphan_attachment(engine: &Engine, attachment_id: Uuid) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch.delete(att_data_key(attachment_id).into_bytes());
    batch.delete(att_meta_key(attachment_id).into_bytes());
    commit_batch(engine, &batch)
}

// ---- E2EE Identities, Devices, Envelopes, and Backups ----

fn stage_evict_devices_and_envelopes(
    engine: &Engine,
    batch: &mut WriteBatch,
    user_id: Uuid,
    evicted_device_ids: &[Uuid],
    evicted_envelopes: &[(Uuid, i32, Uuid)],
) {
    for &dev_id in evicted_device_ids {
        let dev_key = e2ee_dev_key(user_id, dev_id);
        if engine.contains_key(dev_key.as_bytes()) {
            batch.delete(dev_key.into_bytes());
        }
        let idx_key = e2ee_dev_by_id_key(dev_id);
        if engine.contains_key(idx_key.as_bytes()) {
            batch.delete(idx_key.into_bytes());
        }
    }
    for &(conv_id, epoch, target_dev_id) in evicted_envelopes {
        let env_key = e2ee_env_key(conv_id, epoch, target_dev_id);
        if engine.contains_key(env_key.as_bytes()) {
            batch.delete(env_key.into_bytes());
        }
    }
}

pub(super) fn put_user_identity(
    engine: &Engine,
    identity: &UserIdentity,
    revoked_devices: &[UserDevice],
    evicted_device_ids: &[Uuid],
    evicted_envelopes: &[(Uuid, i32, Uuid)],
    delete_backup: bool,
) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &e2ee_id_key(identity.user_id), identity)?;
    for device in revoked_devices {
        batch_put_json(
            &mut batch,
            &e2ee_dev_key(device.user_id, device.device_id),
            device,
        )?;
        batch.set(
            e2ee_dev_by_id_key(device.device_id).into_bytes(),
            device.user_id.to_string().into_bytes(),
        );
    }
    stage_evict_devices_and_envelopes(
        engine,
        &mut batch,
        identity.user_id,
        evicted_device_ids,
        evicted_envelopes,
    );
    if delete_backup {
        let meta_key = e2ee_bak_meta_key(identity.user_id);
        if engine.contains_key(meta_key.as_bytes()) {
            batch.delete(meta_key.into_bytes());
        }
        let data_key = e2ee_bak_data_key(identity.user_id);
        if engine.contains_key(data_key.as_bytes()) {
            batch.delete(data_key.into_bytes());
        }
    }
    commit_batch(engine, &batch)
}

pub(crate) fn get_user_identity(
    engine: &Engine,
    user_id: Uuid,
) -> StorageResult<Option<UserIdentity>> {
    get_json(engine, &e2ee_id_key(user_id))
}

pub(crate) fn list_all_user_identities(engine: &Engine) -> StorageResult<Vec<UserIdentity>> {
    let entries = scan_prefix(engine, b"e2ee_id:")?;
    let mut out = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        out.push(serde_json::from_slice::<UserIdentity>(&bytes)?);
    }
    out.sort_by_key(|a| a.user_id);
    Ok(out)
}

pub(super) fn put_user_device(
    engine: &Engine,
    device: &UserDevice,
    evicted_device_ids: &[Uuid],
    evicted_envelopes: &[(Uuid, i32, Uuid)],
) -> StorageResult<()> {
    let mut to_store = device.clone();
    // Preserve `revoked_at` monotonously so a stale write can never un-revoke an
    // already-revoked device (PR33-L4), unless that device ID was explicitly evicted
    // first in the same atomic transaction.
    let dev_key = e2ee_dev_key(to_store.user_id, to_store.device_id);
    if to_store.revoked_at.is_none()
        && !evicted_device_ids.contains(&to_store.device_id)
        && let Some(existing) = get_json::<UserDevice>(engine, &dev_key)?
        && existing.revoked_at.is_some()
    {
        to_store.revoked_at = existing.revoked_at;
    }
    let mut batch = WriteBatch::new();
    // Match PostgreSQL's evict-then-insert order so an eviction can never erase the
    // newly registered device if keys ever overlap.
    stage_evict_devices_and_envelopes(
        engine,
        &mut batch,
        to_store.user_id,
        evicted_device_ids,
        evicted_envelopes,
    );
    batch_put_json(&mut batch, &dev_key, &to_store)?;
    batch.set(
        e2ee_dev_by_id_key(to_store.device_id).into_bytes(),
        to_store.user_id.to_string().into_bytes(),
    );
    commit_batch(engine, &batch)
}

pub(crate) fn get_user_device(
    engine: &Engine,
    device_id: Uuid,
) -> StorageResult<Option<UserDevice>> {
    let Some(user_id) = get_uuid(engine, &e2ee_dev_by_id_key(device_id))? else {
        return Ok(None);
    };
    get_json(engine, &e2ee_dev_key(user_id, device_id))
}

pub(crate) fn list_user_devices(
    engine: &Engine,
    user_id: Uuid,
    include_revoked: bool,
) -> StorageResult<Vec<UserDevice>> {
    let prefix = format!("e2ee_dev:{user_id}:");
    let entries = scan_prefix(engine, prefix.as_bytes())?;
    let mut devices = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        let dev: UserDevice = serde_json::from_slice(&bytes)?;
        if include_revoked || dev.revoked_at.is_none() {
            devices.push(dev);
        }
    }
    devices.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then(a.device_id.cmp(&b.device_id))
    });
    Ok(devices)
}

pub(crate) fn list_users_e2ee_bundles(
    engine: &Engine,
    user_ids: &[Uuid],
) -> StorageResult<Vec<UserE2eeBundle>> {
    let mut sorted = user_ids.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut bundles = Vec::with_capacity(sorted.len());
    for user_id in sorted {
        // Filter to existing users to match PostgreSQL (PR33-L2).
        if !engine.contains_key(user_key(user_id).as_bytes()) {
            continue;
        }
        let identity = get_user_identity(engine, user_id)?;
        let devices = list_user_devices(engine, user_id, false)?;
        bundles.push(UserE2eeBundle {
            user_id,
            identity,
            devices,
        });
    }
    Ok(bundles)
}

pub(crate) fn list_all_user_devices(engine: &Engine) -> StorageResult<Vec<UserDevice>> {
    let entries = scan_prefix(engine, b"e2ee_dev:")?;
    let mut devices = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        devices.push(serde_json::from_slice::<UserDevice>(&bytes)?);
    }
    devices.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then(a.device_id.cmp(&b.device_id))
    });
    Ok(devices)
}

pub(super) fn put_conversation_e2ee_epoch(
    engine: &Engine,
    mut conv: Conversation,
    envelopes: &[ConversationKeyEnvelope],
) -> StorageResult<()> {
    conv.members.sort();
    conv.members.dedup();
    if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
        conv.last_seq = existing.last_seq.max(conv.last_seq);
        conv.current_e2ee_epoch = existing.current_e2ee_epoch.max(conv.current_e2ee_epoch);
    }
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
    stage_index_conversation(engine, &mut batch, &conv, None)?;
    for env in envelopes {
        batch_put_json(
            &mut batch,
            &e2ee_env_key(env.conversation_id, env.epoch, env.target_device_id),
            env,
        )?;
    }
    commit_batch(engine, &batch)
}

pub(super) fn put_conversation_e2ee_envelopes(
    engine: &Engine,
    envelopes: &[ConversationKeyEnvelope],
) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    for env in envelopes {
        batch_put_json(
            &mut batch,
            &e2ee_env_key(env.conversation_id, env.epoch, env.target_device_id),
            env,
        )?;
    }
    commit_batch(engine, &batch)
}

pub(super) fn delete_conversation_e2ee_envelopes(
    engine: &Engine,
    envelopes: &[(Uuid, i32, Uuid)],
) -> StorageResult<()> {
    if envelopes.is_empty() {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    for &(conv_id, epoch, target_device_id) in envelopes {
        let key = e2ee_env_key(conv_id, epoch, target_device_id);
        if engine.contains_key(key.as_bytes()) {
            batch.delete(key.into_bytes());
        }
    }
    commit_batch(engine, &batch)
}

/// Lists up to `limit` envelopes in `conversation_id` for `target_device_id` with
/// `epoch > max(after_epoch, min_e2ee_epoch - 1)` by parsing `{epoch:020}` directly from
/// the sorted key index and stopping as soon as `limit` rows are read (PR33-H4, PR33-M3).
pub(crate) fn list_conversation_e2ee_envelopes_for_device(
    engine: &Engine,
    conversation_id: Uuid,
    actor_id: Uuid,
    target_device_id: Uuid,
    after_epoch: i32,
    limit: usize,
) -> StorageResult<Vec<ConversationKeyEnvelope>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let member_min_epoch =
        get_json::<i32>(engine, &conv_member_min_e2ee_epoch_key(conversation_id, actor_id))?
            .unwrap_or(1);
    let min_exclusive = after_epoch.max(0).max(member_min_epoch.saturating_sub(1));
    let prefix = format!("e2ee_env:{conversation_id}:{target_device_id}:");
    let mut keys = engine.keys_with_prefix(prefix.as_bytes());
    keys.sort();
    let mut envelopes = Vec::with_capacity(limit.min(keys.len()));
    for key in keys {
        let key_str = std::str::from_utf8(&key)
            .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 e2ee_env key: {e}")))?;
        let Some(epoch_str) = key_str.strip_prefix(&prefix) else {
            continue;
        };
        let Ok(epoch) = epoch_str.parse::<i32>() else {
            continue;
        };
        if epoch <= min_exclusive {
            continue;
        }
        if let Some(env) = get_json::<ConversationKeyEnvelope>(engine, key_str)? {
            envelopes.push(env);
            if envelopes.len() >= limit {
                break;
            }
        }
    }
    Ok(envelopes)
}

pub(crate) fn list_all_conversation_e2ee_envelopes(
    engine: &Engine,
) -> StorageResult<Vec<ConversationKeyEnvelope>> {
    let entries = scan_prefix(engine, b"e2ee_env:")?;
    let mut envelopes = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        envelopes.push(serde_json::from_slice::<ConversationKeyEnvelope>(&bytes)?);
    }
    envelopes.sort_by(|a, b| {
        a.conversation_id
            .cmp(&b.conversation_id)
            .then(a.epoch.cmp(&b.epoch))
            .then(a.target_device_id.cmp(&b.target_device_id))
    });
    Ok(envelopes)
}

pub(super) fn put_user_key_backup(engine: &Engine, backup: &UserKeyBackup) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    batch_put_json(&mut batch, &e2ee_bak_meta_key(backup.user_id), &backup.meta())?;
    batch.set(
        e2ee_bak_data_key(backup.user_id).into_bytes(),
        backup.ciphertext.clone(),
    );
    commit_batch(engine, &batch)
}

pub(super) fn delete_user_key_backup(engine: &Engine, user_id: Uuid) -> StorageResult<()> {
    let mut batch = WriteBatch::new();
    let meta_key = e2ee_bak_meta_key(user_id);
    if engine.contains_key(meta_key.as_bytes()) {
        batch.delete(meta_key.into_bytes());
    }
    let data_key = e2ee_bak_data_key(user_id);
    if engine.contains_key(data_key.as_bytes()) {
        batch.delete(data_key.into_bytes());
    }
    commit_batch(engine, &batch)
}

pub(crate) fn get_user_key_backup(
    engine: &Engine,
    user_id: Uuid,
) -> StorageResult<Option<UserKeyBackup>> {
    let Some(meta) = get_json::<UserKeyBackupMeta>(engine, &e2ee_bak_meta_key(user_id))? else {
        return Ok(None);
    };
    let Some(ciphertext) = get_bytes(engine, &e2ee_bak_data_key(user_id))? else {
        return Err(StorageError::CustomDb(format!(
            "e2ee backup for user '{user_id}' metadata exists but ciphertext bytes are missing"
        )));
    };
    // Guard against a concurrent two-key torn read between `e2ee_bak:` and `e2ee_bak_data:`
    // (PR33-M5); `MirroredStore::get_user_key_backup` flushes and retries once on error.
    if ciphertext.len() as i64 != meta.byte_size
        || crate::models::sha256_hex(&ciphertext) != meta.sha256
    {
        return Err(StorageError::CustomDb(format!(
            "e2ee backup for user '{user_id}' metadata and ciphertext checksum mismatch (transient torn read or corruption)"
        )));
    }
    Ok(Some(UserKeyBackup {
        user_id: meta.user_id,
        version: meta.version,
        nonce: meta.nonce,
        ciphertext,
        updated_at: meta.updated_at,
    }))
}

pub(crate) fn list_all_user_key_backup_metas(
    engine: &Engine,
) -> StorageResult<Vec<UserKeyBackupMeta>> {
    let entries = scan_prefix(engine, b"e2ee_bak:")?;
    let mut metas = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        metas.push(serde_json::from_slice::<UserKeyBackupMeta>(&bytes)?);
    }
    metas.sort_by_key(|a| a.user_id);
    Ok(metas)
}

/// Returns every `device_id` present in the `e2ee_dev_by_id:` secondary index without
/// scanning primary device records, allowing full audits to catch orphaned index keys.
pub(crate) fn list_all_e2ee_dev_by_id_keys(engine: &Engine) -> StorageResult<Vec<Uuid>> {
    let keys = engine.keys_with_prefix(b"e2ee_dev_by_id:");
    let mut ids = Vec::with_capacity(keys.len());
    for key in keys {
        let key_str = std::str::from_utf8(&key)
            .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 e2ee_dev_by_id key: {e}")))?;
        let suffix = key_str
            .strip_prefix("e2ee_dev_by_id:")
            .unwrap_or_default();
        let id = Uuid::parse_str(suffix).map_err(|e| {
            StorageError::CustomDb(format!("invalid UUID in e2ee_dev_by_id key '{key_str}': {e}"))
        })?;
        ids.push(id);
    }
    ids.sort();
    Ok(ids)
}

/// Returns every `user_id` present in `e2ee_bak_data:` without loading ciphertext blobs
/// into memory, allowing full audits to catch orphaned backup ciphertext blobs.
pub(crate) fn list_all_e2ee_backup_data_keys(engine: &Engine) -> StorageResult<Vec<Uuid>> {
    let keys = engine.keys_with_prefix(b"e2ee_bak_data:");
    let mut ids = Vec::with_capacity(keys.len());
    for key in keys {
        let key_str = std::str::from_utf8(&key)
            .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 e2ee_bak_data key: {e}")))?;
        let suffix = key_str
            .strip_prefix("e2ee_bak_data:")
            .unwrap_or_default();
        let id = Uuid::parse_str(suffix).map_err(|e| {
            StorageError::CustomDb(format!("invalid UUID in e2ee_bak_data key '{key_str}': {e}"))
        })?;
        ids.push(id);
    }
    ids.sort();
    Ok(ids)
}

/// Deletes every key outside `meta:*` so resuming an interrupted startup backfill
/// (`meta:backfill_state == "in_progress"`) starts from a clean slate without stale
/// partial rows lingering in `db-engine` (PR33-M5).
pub(super) fn purge_all_non_meta_keys(engine: &Engine) -> StorageResult<usize> {
    let keys = engine.keys_with_prefix(b"");
    let mut batch = WriteBatch::new();
    let mut deleted = 0usize;
    for key in keys {
        if key.starts_with(b"meta:") {
            continue;
        }
        batch.delete(key);
        deleted += 1;
    }
    commit_batch(engine, &batch)?;
    Ok(deleted)
}
