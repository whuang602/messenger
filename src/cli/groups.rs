use serde_json::json;
use uuid::Uuid;

use crate::cli::args::GroupCommand;
use crate::cli::client::ApiClient;
use crate::cli::format::{
    format_group_members, format_groups, format_history_visibility_detail, group_display_name,
    sanitize_terminal_text,
};
use crate::cli::session::SavedSession;
use crate::models::{
    ConversationKind, ConversationSummary, normalize_group_name, normalize_username,
};

use super::{CliFailure, print_json, username_map};

pub(super) async fn run_group_command(
    api: &ApiClient,
    saved: &SavedSession,
    cmd: GroupCommand,
    json_output: bool,
) -> Result<(), CliFailure> {
    match cmd {
        GroupCommand::Create {
            name,
            members,
            share_history,
        } => {
            let normalized_name = normalize_group_name(&name).map_err(CliFailure::error)?;
            let mut member_usernames = Vec::new();
            let mut member_ids = Vec::new();
            for raw in members {
                let trimmed = raw.trim();
                let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
                if let Ok(uid) = Uuid::parse_str(stripped) {
                    member_ids.push(uid);
                } else {
                    let uname = normalize_username(stripped).map_err(CliFailure::error)?;
                    member_usernames.push(uname);
                }
            }
            let conv = api
                .create_group(
                    &saved.token,
                    &normalized_name,
                    &member_usernames,
                    &member_ids,
                    share_history,
                )
                .await?;
            if json_output {
                print_json(&conv)?;
            } else {
                let users = api.list_users(&saved.token).await.unwrap_or_default();
                let users_by_id = username_map(&users, &saved.user);
                let mut ordered = conv.members.clone();
                ordered.sort_by(|a, b| {
                    let a_owner = conv.creator_id == Some(*a);
                    let b_owner = conv.creator_id == Some(*b);
                    b_owner.cmp(&a_owner).then_with(|| {
                        let a_name = users_by_id.get(a).map(String::as_str).unwrap_or("");
                        let b_name = users_by_id.get(b).map(String::as_str).unwrap_or("");
                        a_name.cmp(b_name).then_with(|| a.cmp(b))
                    })
                });
                let member_labels: Vec<String> = ordered
                    .into_iter()
                    .map(|uid| {
                        let handle = users_by_id
                            .get(&uid)
                            .map(|u| format!("@{}", sanitize_terminal_text(u, false)))
                            .unwrap_or_else(|| uid.to_string());
                        if conv.creator_id == Some(uid) {
                            format!("{handle} (owner)")
                        } else {
                            handle
                        }
                    })
                    .collect();
                println!(
                    "Created group \"{}\" ({})",
                    group_display_name(&conv),
                    conv.id
                );
                println!(
                    "Members ({}): {}",
                    conv.members.len(),
                    member_labels.join(", ")
                );
                println!(
                    "History for new members: {}",
                    format_history_visibility_detail(conv.share_history_with_new_members)
                );
            }
            Ok(())
        }

        GroupCommand::List => {
            let convs = api.list_conversations(&saved.token).await?;
            let groups: Vec<ConversationSummary> = convs
                .into_iter()
                .filter(|c| c.kind == ConversationKind::Group)
                .collect();
            if json_output {
                print_json(&json!({ "groups": groups }))?;
            } else {
                println!("{}", format_groups(&groups));
            }
            Ok(())
        }

        GroupCommand::Members { group } => {
            let target = resolve_group(api, saved, &group).await?;
            let users = api.list_users(&saved.token).await?;
            let users_by_id = username_map(&users, &saved.user);
            if json_output {
                let mut ordered = target.members.clone();
                ordered.sort_by(|a, b| {
                    let a_owner = target.creator_id == Some(*a);
                    let b_owner = target.creator_id == Some(*b);
                    b_owner.cmp(&a_owner).then_with(|| {
                        let a_name = users_by_id.get(a).map(String::as_str).unwrap_or("");
                        let b_name = users_by_id.get(b).map(String::as_str).unwrap_or("");
                        a_name.cmp(b_name).then_with(|| a.cmp(b))
                    })
                });
                let members_json: Vec<serde_json::Value> = ordered
                    .into_iter()
                    .map(|uid| {
                        json!({
                            "id": uid,
                            "username": users_by_id.get(&uid).cloned(),
                            "is_owner": target.creator_id == Some(uid),
                        })
                    })
                    .collect();
                print_json(&json!({
                    "conversation_id": target.id,
                    "name": target.name,
                    "creator_id": target.creator_id,
                    "share_history_with_new_members": target.share_history_with_new_members,
                    "members": members_json,
                }))?;
            } else {
                println!(
                    "{}",
                    format_group_members(&target.conversation, saved.user.id, &users_by_id)
                );
            }
            Ok(())
        }

        GroupCommand::Add { group, user } => {
            let target = resolve_group(api, saved, &group).await?;
            let stripped = user.trim().strip_prefix('@').unwrap_or(user.trim());
            let (updated, label) = if let Ok(uid) = Uuid::parse_str(stripped) {
                let updated = api
                    .add_conversation_member_by_id(&saved.token, target.id, uid)
                    .await?;
                (updated, uid.to_string())
            } else {
                let username = normalize_username(stripped).map_err(CliFailure::error)?;
                let updated = api
                    .add_conversation_member_by_username(&saved.token, target.id, &username)
                    .await?;
                (updated, format!("@{username}"))
            };
            if json_output {
                print_json(&updated)?;
            } else {
                let count = updated.members.len();
                let unit = if count == 1 { "member" } else { "members" };
                println!(
                    "Added {} to group \"{}\" ({}) — {count} {unit}",
                    sanitize_terminal_text(&label, false),
                    group_display_name(&updated),
                    updated.id
                );
            }
            Ok(())
        }

        GroupCommand::Remove { group, user } => {
            let target = resolve_group(api, saved, &group).await?;
            let stripped = user.trim().strip_prefix('@').unwrap_or(user.trim());
            let (target_user_id, label) = if let Ok(uid) = Uuid::parse_str(stripped) {
                (uid, uid.to_string())
            } else {
                let username = normalize_username(stripped).map_err(CliFailure::error)?;
                let users = api.list_users(&saved.token).await?;
                let found_id = if saved.user.username == username {
                    Some(saved.user.id)
                } else {
                    users
                        .into_iter()
                        .find(|u| u.username == username)
                        .map(|u| u.id)
                };
                let uid = found_id
                    .ok_or_else(|| CliFailure::error(format!("user '@{username}' not found")))?;
                (uid, format!("@{username}"))
            };
            let updated = api
                .remove_conversation_member(&saved.token, target.id, target_user_id)
                .await?;
            if json_output {
                print_json(&updated)?;
            } else {
                let count = updated.members.len();
                let unit = if count == 1 { "member" } else { "members" };
                println!(
                    "Removed {} from group \"{}\" ({}) — {count} {unit}",
                    sanitize_terminal_text(&label, false),
                    group_display_name(&updated),
                    updated.id
                );
            }
            Ok(())
        }

        GroupCommand::Rename { group, new_name } => {
            let normalized = normalize_group_name(&new_name).map_err(CliFailure::error)?;
            let target = resolve_group(api, saved, &group).await?;
            let old_name = group_display_name(&target.conversation);
            let updated = api
                .rename_conversation(&saved.token, target.id, &normalized)
                .await?;
            if json_output {
                print_json(&updated)?;
            } else {
                println!(
                    "Renamed group ({}) from \"{old_name}\" to \"{}\"",
                    updated.id,
                    group_display_name(&updated)
                );
            }
            Ok(())
        }

        GroupCommand::HistoryVisibility {
            group,
            share_history,
        } => {
            let target = resolve_group(api, saved, &group).await?;
            let updated = api
                .set_group_history_visibility(&saved.token, target.id, share_history)
                .await?;
            if json_output {
                print_json(&updated)?;
            } else {
                println!(
                    "Updated group \"{}\" ({}): history for new members is now {}",
                    group_display_name(&updated),
                    updated.id,
                    format_history_visibility_detail(updated.share_history_with_new_members)
                );
            }
            Ok(())
        }

        GroupCommand::Leave { group } => {
            let target = resolve_group(api, saved, &group).await?;
            let old_name = group_display_name(&target.conversation);
            let updated = api
                .remove_conversation_member(&saved.token, target.id, saved.user.id)
                .await?;
            if json_output {
                print_json(&updated)?;
            } else {
                println!("Left group \"{old_name}\" ({})", target.id);
            }
            Ok(())
        }
    }
}

fn ambiguous_group_error(query: &str, matches: &[&ConversationSummary]) -> CliFailure {
    let items: Vec<String> = matches
        .iter()
        .map(|c| {
            format!(
                "{} (\"{}\", {} members)",
                c.id,
                group_display_name(&c.conversation),
                c.members.len()
            )
        })
        .collect();
    CliFailure::error(format!(
        "ambiguous group name '{}' matches {} groups; specify a group ID instead: {}",
        query,
        matches.len(),
        items.join(", ")
    ))
}

pub(super) async fn resolve_group(
    api: &ApiClient,
    saved: &SavedSession,
    raw_group: &str,
) -> Result<ConversationSummary, CliFailure> {
    let trimmed = raw_group.trim();
    if trimmed.is_empty() {
        return Err(CliFailure::error("group name or ID cannot be empty"));
    }

    let convs = api.list_conversations(&saved.token).await?;
    let groups: Vec<ConversationSummary> = convs
        .into_iter()
        .filter(|c| c.kind == ConversationKind::Group)
        .collect();

    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        if let Some(found) = groups.into_iter().find(|c| c.id == uuid) {
            return Ok(found);
        }
        return Err(CliFailure::error(format!(
            "group '{trimmed}' not found (or you are not a member)"
        )));
    }

    let exact: Vec<&ConversationSummary> = groups
        .iter()
        .filter(|c| c.name.as_deref() == Some(trimmed))
        .collect();
    match exact.len() {
        1 => return Ok(exact[0].clone()),
        n if n > 1 => return Err(ambiguous_group_error(trimmed, &exact)),
        _ => {}
    }

    let lower = trimmed.to_lowercase();
    let ci: Vec<&ConversationSummary> = groups
        .iter()
        .filter(|c| {
            c.name
                .as_deref()
                .map(|n| n.to_lowercase() == lower)
                .unwrap_or(false)
        })
        .collect();
    match ci.len() {
        1 => Ok(ci[0].clone()),
        n if n > 1 => Err(ambiguous_group_error(trimmed, &ci)),
        _ => Err(CliFailure::error(format!(
            "group '{trimmed}' not found (run `messenger group list` to see your groups)"
        ))),
    }
}
