use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::error::AppError;

use super::state::AppState;

/// Failed/in-flight login throttling limits within the sliding window.
const LOGIN_MAX_IP_USER_ATTEMPTS: usize = 10;
const LOGIN_MAX_IP_ATTEMPTS: usize = 30;
const LOGIN_MAX_USER_ATTEMPTS: usize = 50;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_FAILURE_MAP_CAP: usize = 10_000;
/// Per-IP registration throttling limits within the sliding window.
const REGISTER_MAX_IP_ATTEMPTS: usize = 20;
const REGISTER_MAX_IP_INVITE_FAILURES: usize = 10;
const REGISTER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const REGISTER_RATE_LIMIT_MAP_CAP: usize = 10_000;
/// Group creation throttling: max group creations per user within the sliding window.
const GROUP_CREATE_MAX_PER_WINDOW: usize = 20;
const GROUP_CREATE_WINDOW: Duration = Duration::from_secs(60);
const USER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const USER_RATE_LIMIT_MAP_CAP: usize = 10_000;

#[derive(Default)]
struct LoginBucket {
    in_flight: usize,
    failures: Vec<Instant>,
}

impl LoginBucket {
    fn prune(&mut self, cutoff: Instant) {
        self.failures.retain(|&t| t > cutoff);
    }

    fn active_count(&self) -> usize {
        self.in_flight.saturating_add(self.failures.len())
    }

    fn is_empty(&self) -> bool {
        self.in_flight == 0 && self.failures.is_empty()
    }
}

#[derive(Default)]
pub(super) struct LoginRateLimiter {
    by_ip_user: HashMap<(IpAddr, String), LoginBucket>,
    by_ip: HashMap<IpAddr, LoginBucket>,
    by_user: HashMap<String, LoginBucket>,
}

/// RAII reservation for an in-flight login verification attempt.
///
/// Created atomically under the rate-limiter mutex before Argon2id runs so
/// concurrent bursts can never bypass bucket caps. Calling [`Self::mark_succeeded`]
/// or [`Self::cancel`] releases `in_flight` without adding a failure; dropping the
/// guard otherwise (verification mismatch, disconnect, or panic) converts the
/// in-flight reservation into a recorded failure timestamp in all three buckets.
pub(super) struct LoginAttemptGuard {
    limiter: Arc<Mutex<LoginRateLimiter>>,
    client_ip: IpAddr,
    username: String,
    settled: bool,
}

impl LoginAttemptGuard {
    pub(super) fn mark_succeeded(mut self) {
        self.settled = true;
        self.release_in_flight();
    }

    pub(super) fn cancel(mut self) {
        self.settled = true;
        self.release_in_flight();
    }

    fn release_in_flight(&self) {
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        let ip_user_key = (self.client_ip, self.username.clone());
        decrement_login_in_flight(&mut guard.by_ip_user, &ip_user_key);
        decrement_login_in_flight(&mut guard.by_ip, &self.client_ip);
        decrement_login_in_flight(&mut guard.by_user, &self.username);
    }
}

impl Drop for LoginAttemptGuard {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(LOGIN_FAILURE_WINDOW).unwrap_or(now);
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        let ip_user_key = (self.client_ip, self.username.clone());
        convert_in_flight_to_failure(&mut guard.by_ip_user, ip_user_key, now, cutoff);
        convert_in_flight_to_failure(&mut guard.by_ip, self.client_ip, now, cutoff);
        convert_in_flight_to_failure(&mut guard.by_user, self.username.clone(), now, cutoff);
    }
}

#[derive(Default)]
pub(super) struct RegistrationRateLimiter {
    attempts_by_ip: HashMap<IpAddr, Vec<Instant>>,
    invite_failures_by_ip: HashMap<IpAddr, LoginBucket>,
}

/// RAII reservation for an in-flight invite-code verification during registration.
///
/// Created atomically under `registration_limiter` before `constant_time_token_eq`
/// runs so parallel bursts cannot exceed `REGISTER_MAX_IP_INVITE_FAILURES`. Calling
/// [`Self::mark_passed`] releases `in_flight`; dropping otherwise records a failed
/// invite-code attempt timestamp for the client IP.
pub(super) struct RegistrationInviteCheckGuard {
    limiter: Arc<Mutex<RegistrationRateLimiter>>,
    client_ip: IpAddr,
    passed: bool,
}

impl RegistrationInviteCheckGuard {
    pub(super) fn mark_passed(mut self) {
        self.passed = true;
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        decrement_login_in_flight(&mut guard.invite_failures_by_ip, &self.client_ip);
    }
}

impl Drop for RegistrationInviteCheckGuard {
    fn drop(&mut self) {
        if self.passed {
            return;
        }
        let now = Instant::now();
        let cutoff = now
            .checked_sub(REGISTER_RATE_LIMIT_WINDOW)
            .unwrap_or(now);
        let mut guard = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        convert_in_flight_to_failure_with_cap(
            &mut guard.invite_failures_by_ip,
            self.client_ip,
            now,
            cutoff,
            REGISTER_RATE_LIMIT_MAP_CAP,
        );
    }
}

fn check_login_bucket<K: Eq + Hash>(
    map: &mut HashMap<K, LoginBucket>,
    key: &K,
    cutoff: Instant,
    limit: usize,
) -> bool {
    if let Some(bucket) = map.get_mut(key) {
        bucket.prune(cutoff);
        if bucket.active_count() >= limit {
            return false;
        }
        if bucket.is_empty() {
            map.remove(key);
        }
    }
    true
}

fn enforce_login_map_cap_with_cap<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: &K,
    cutoff: Instant,
    cap: usize,
) {
    if map.len() < cap || map.contains_key(key) {
        return;
    }
    map.retain(|_, b| {
        b.prune(cutoff);
        !b.is_empty()
    });
    // Fail closed: evict the oldest inactive entry first, falling back to oldest overall.
    while map.len() >= cap {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, b)| (b.in_flight > 0, b.failures.last().copied().unwrap_or(cutoff)))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn enforce_login_map_cap<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: &K,
    cutoff: Instant,
) {
    enforce_login_map_cap_with_cap(map, key, cutoff, LOGIN_FAILURE_MAP_CAP);
}

fn enforce_sliding_window_map_cap<K: Eq + Hash + Copy>(
    map: &mut HashMap<K, Vec<Instant>>,
    key: &K,
    cutoff: Instant,
    cap: usize,
) {
    if map.len() < cap || map.contains_key(key) {
        return;
    }
    map.retain(|_, ts| {
        ts.retain(|&t| t > cutoff);
        !ts.is_empty()
    });
    while map.len() >= cap {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, ts)| ts.last().copied().unwrap_or(cutoff))
            .map(|(&k, _)| k)
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn decrement_login_in_flight<K: Eq + Hash>(map: &mut HashMap<K, LoginBucket>, key: &K) {
    if let Some(bucket) = map.get_mut(key) {
        bucket.in_flight = bucket.in_flight.saturating_sub(1);
        if bucket.is_empty() {
            map.remove(key);
        }
    }
}

fn convert_in_flight_to_failure_with_cap<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: K,
    now: Instant,
    cutoff: Instant,
    cap: usize,
) {
    enforce_login_map_cap_with_cap(map, &key, cutoff, cap);
    let bucket = map.entry(key).or_default();
    bucket.in_flight = bucket.in_flight.saturating_sub(1);
    bucket.prune(cutoff);
    bucket.failures.push(now);
}

fn convert_in_flight_to_failure<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, LoginBucket>,
    key: K,
    now: Instant,
    cutoff: Instant,
) {
    convert_in_flight_to_failure_with_cap(map, key, now, cutoff, LOGIN_FAILURE_MAP_CAP);
}

impl AppState {
    pub(super) fn reserve_login_attempt(
        &self,
        client_ip: IpAddr,
        username: &str,
    ) -> Result<LoginAttemptGuard, AppError> {
        let now = Instant::now();
        let cutoff = now.checked_sub(LOGIN_FAILURE_WINDOW).unwrap_or(now);
        let ip_user_key = (client_ip, username.to_string());
        let mut guard = self
            .login_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let ip_user_ok = check_login_bucket(
            &mut guard.by_ip_user,
            &ip_user_key,
            cutoff,
            LOGIN_MAX_IP_USER_ATTEMPTS,
        );
        let ip_ok = check_login_bucket(&mut guard.by_ip, &client_ip, cutoff, LOGIN_MAX_IP_ATTEMPTS);
        let user_ok = check_login_bucket(
            &mut guard.by_user,
            &ip_user_key.1,
            cutoff,
            LOGIN_MAX_USER_ATTEMPTS,
        );
        if !ip_user_ok || !ip_ok || !user_ok {
            return Err(AppError::TooManyRequests(
                "too many failed login attempts; please wait a minute and try again".into(),
            ));
        }

        enforce_login_map_cap(&mut guard.by_ip_user, &ip_user_key, cutoff);
        enforce_login_map_cap(&mut guard.by_ip, &client_ip, cutoff);
        enforce_login_map_cap(&mut guard.by_user, &ip_user_key.1, cutoff);

        guard.by_ip_user.entry(ip_user_key.clone()).or_default().in_flight += 1;
        guard.by_ip.entry(client_ip).or_default().in_flight += 1;
        guard.by_user.entry(ip_user_key.1.clone()).or_default().in_flight += 1;

        Ok(LoginAttemptGuard {
            limiter: Arc::clone(&self.login_limiter),
            client_ip,
            username: ip_user_key.1,
            settled: false,
        })
    }

    pub(super) fn reserve_registration_attempt(
        &self,
        client_ip: IpAddr,
        require_invite: bool,
    ) -> Result<Option<RegistrationInviteCheckGuard>, AppError> {
        let now = Instant::now();
        let cutoff = now
            .checked_sub(REGISTER_RATE_LIMIT_WINDOW)
            .unwrap_or(now);
        let mut guard = self
            .registration_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if let Some(timestamps) = guard.attempts_by_ip.get_mut(&client_ip) {
            timestamps.retain(|&t| t > cutoff);
            if timestamps.len() >= REGISTER_MAX_IP_ATTEMPTS {
                return Err(AppError::TooManyRequests(
                    "too many registration attempts; please wait a minute and try again".into(),
                ));
            }
            if timestamps.is_empty() {
                guard.attempts_by_ip.remove(&client_ip);
            }
        }

        if require_invite
            && !check_login_bucket(
                &mut guard.invite_failures_by_ip,
                &client_ip,
                cutoff,
                REGISTER_MAX_IP_INVITE_FAILURES,
            )
        {
            return Err(AppError::TooManyRequests(
                "too many failed invite code attempts; please wait a minute and try again".into(),
            ));
        }

        enforce_sliding_window_map_cap(
            &mut guard.attempts_by_ip,
            &client_ip,
            cutoff,
            REGISTER_RATE_LIMIT_MAP_CAP,
        );
        guard.attempts_by_ip.entry(client_ip).or_default().push(now);

        let invite_guard = if require_invite {
            enforce_login_map_cap_with_cap(
                &mut guard.invite_failures_by_ip,
                &client_ip,
                cutoff,
                REGISTER_RATE_LIMIT_MAP_CAP,
            );
            guard
                .invite_failures_by_ip
                .entry(client_ip)
                .or_default()
                .in_flight += 1;
            Some(RegistrationInviteCheckGuard {
                limiter: Arc::clone(&self.registration_limiter),
                client_ip,
                passed: false,
            })
        } else {
            None
        };

        Ok(invite_guard)
    }

    fn check_sliding_window_rate_limit(
        map: &Mutex<HashMap<Uuid, Vec<Instant>>>,
        user_id: Uuid,
        max_per_window: usize,
        window: Duration,
        error_msg: &str,
    ) -> Result<(), AppError> {
        if max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(timestamps) = guard.get_mut(&user_id) {
            timestamps.retain(|&t| t > cutoff);
            if timestamps.len() >= max_per_window {
                return Err(AppError::TooManyRequests(error_msg.into()));
            }
            if timestamps.is_empty() {
                guard.remove(&user_id);
            }
        }
        Ok(())
    }

    fn acquire_sliding_window_rate_limit_slot(
        map: &Mutex<HashMap<Uuid, Vec<Instant>>>,
        user_id: Uuid,
        max_per_window: usize,
        window: Duration,
        error_msg: &str,
    ) -> Result<(), AppError> {
        if max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        enforce_sliding_window_map_cap(&mut guard, &user_id, cutoff, USER_RATE_LIMIT_MAP_CAP);
        let entry = guard.entry(user_id).or_default();
        entry.retain(|&t| t > cutoff);
        if entry.len() >= max_per_window {
            return Err(AppError::TooManyRequests(error_msg.into()));
        }
        entry.push(now);
        Ok(())
    }

    pub(super) fn check_group_create_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.group_creations,
            user_id,
            GROUP_CREATE_MAX_PER_WINDOW,
            GROUP_CREATE_WINDOW,
            "too many group creations; please wait a minute and try again",
        )
    }

    pub(super) fn acquire_group_create_rate_limit_slot(
        &self,
        user_id: Uuid,
    ) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.group_creations,
            user_id,
            GROUP_CREATE_MAX_PER_WINDOW,
            GROUP_CREATE_WINDOW,
            "too many group creations; please wait a minute and try again",
        )
    }

    pub(super) fn check_message_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.message_rate_limits,
            user_id,
            self.max_messages_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "message rate limit exceeded; please slow down and try again shortly",
        )
    }

    pub(super) fn acquire_message_rate_limit_slot(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.message_rate_limits,
            user_id,
            self.max_messages_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "message rate limit exceeded; please slow down and try again shortly",
        )
    }

    pub(super) fn check_attachment_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.attachment_rate_limits,
            user_id,
            self.max_attachments_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "attachment upload rate limit exceeded; please wait a minute and try again",
        )
    }

    pub(super) fn acquire_attachment_rate_limit_slot(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.attachment_rate_limits,
            user_id,
            self.max_attachments_per_minute,
            USER_RATE_LIMIT_WINDOW,
            "attachment upload rate limit exceeded; please wait a minute and try again",
        )
    }

    pub(super) fn check_e2ee_write_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.e2ee_write_rate_limits,
            user_id,
            E2EE_WRITE_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "E2EE key management rate limit exceeded; please slow down and try again shortly",
        )
    }

    pub(super) fn acquire_e2ee_write_rate_limit_slot(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.e2ee_write_rate_limits,
            user_id,
            E2EE_WRITE_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "E2EE key management rate limit exceeded; please slow down and try again shortly",
        )
    }

    pub(super) fn check_e2ee_backup_rate_limit(&self, user_id: Uuid) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.e2ee_backup_rate_limits,
            user_id,
            E2EE_BACKUP_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "E2EE backup rate limit exceeded; please wait a minute and try again",
        )
    }

    pub(super) fn acquire_e2ee_backup_rate_limit_slot(
        &self,
        user_id: Uuid,
    ) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.e2ee_backup_rate_limits,
            user_id,
            E2EE_BACKUP_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "E2EE backup rate limit exceeded; please wait a minute and try again",
        )
    }

    pub(super) fn check_e2ee_conv_epoch_rate_limit(
        &self,
        conversation_id: Uuid,
    ) -> Result<(), AppError> {
        Self::check_sliding_window_rate_limit(
            &self.e2ee_conv_epoch_rate_limits,
            conversation_id,
            E2EE_CONV_EPOCH_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "conversation E2EE epoch rotation rate limit exceeded; please slow down and try again shortly",
        )
    }

    pub(super) fn acquire_e2ee_conv_epoch_rate_limit_slot(
        &self,
        conversation_id: Uuid,
    ) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.e2ee_conv_epoch_rate_limits,
            conversation_id,
            E2EE_CONV_EPOCH_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "conversation E2EE epoch rotation rate limit exceeded; please slow down and try again shortly",
        )
    }

    pub(super) fn acquire_e2ee_bundle_rate_limit_slot(
        &self,
        user_id: Uuid,
    ) -> Result<(), AppError> {
        Self::acquire_sliding_window_rate_limit_slot(
            &self.e2ee_bundle_rate_limits,
            user_id,
            E2EE_BUNDLE_MAX_PER_WINDOW,
            USER_RATE_LIMIT_WINDOW,
            "E2EE bundle query rate limit exceeded; please slow down and try again shortly",
        )
    }
}

/// Per-user / per-conversation 60-second sliding-window caps for E2EE endpoints.
const E2EE_WRITE_MAX_PER_WINDOW: usize = 60;
const E2EE_CONV_EPOCH_MAX_PER_WINDOW: usize = 60;
const E2EE_BACKUP_MAX_PER_WINDOW: usize = 20;
const E2EE_BUNDLE_MAX_PER_WINDOW: usize = 120;
