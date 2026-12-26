use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::ConsoleMode;

pub const DEFAULT_BFF_SESSION_TTL_SECS: u64 = 28_800; // 8 hours
pub const DEFAULT_BFF_MAX_SESSIONS: usize = 10_000;
const VALKEY_KEY_PREFIX: &str = "rciam:bff:sess:";
const VALKEY_OP_TIMEOUT: Duration = Duration::from_secs(5);

#[must_use]
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BffSession {
    pub mode: ConsoleMode,
    pub tenant: String,
    pub scopes: Vec<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub created_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
}

impl fmt::Debug for BffSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffSession")
            .field("mode", &self.mode)
            .field("tenant", &self.tenant)
            .field("scopes", &self.scopes)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("created_at_epoch_secs", &self.created_at_epoch_secs)
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .finish()
    }
}

impl BffSession {
    #[must_use]
    pub fn new(
        mode: ConsoleMode,
        tenant: String,
        scopes: Vec<String>,
        access_token: String,
        refresh_token: Option<String>,
        ttl_secs: u64,
    ) -> Self {
        let now = now_epoch_secs();
        Self {
            mode,
            tenant,
            scopes,
            access_token,
            refresh_token,
            created_at_epoch_secs: now,
            expires_at_epoch_secs: now.saturating_add(ttl_secs),
        }
    }

    #[must_use]
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at_epoch_secs <= now
    }
}

#[async_trait]
pub trait BffSessionStore: Send + Sync {
    async fn get(&self, sid: Uuid) -> Option<BffSession>;
    async fn insert(&self, sid: Uuid, session: BffSession);
    async fn remove(&self, sid: Uuid) -> Option<BffSession>;
    async fn update_tokens(
        &self,
        sid: Uuid,
        access_token: String,
        refresh_token: Option<String>,
        scopes: Option<Vec<String>>,
    );
}

/// Bounded-capacity, TTL-enforcing in-memory session store.
///
/// Suitable for single-instance local development and unit tests.
pub struct InMemoryBffSessionStore {
    sessions: RwLock<HashMap<Uuid, BffSession>>,
    max_entries: usize,
}

impl InMemoryBffSessionStore {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            max_entries,
        }
    }

    #[cfg(test)]
    pub async fn len(&self) -> usize {
        self.sessions.read().await.len()
    }
}

impl Default for InMemoryBffSessionStore {
    fn default() -> Self {
        Self::new(DEFAULT_BFF_MAX_SESSIONS)
    }
}

#[async_trait]
impl BffSessionStore for InMemoryBffSessionStore {
    async fn get(&self, sid: Uuid) -> Option<BffSession> {
        let now = now_epoch_secs();
        let maybe = self.sessions.read().await.get(&sid).cloned();
        match maybe {
            Some(sess) if !sess.is_expired(now) => Some(sess),
            Some(_) => {
                let mut guard = self.sessions.write().await;
                if guard.get(&sid).is_some_and(|s| s.is_expired(now)) {
                    guard.remove(&sid);
                }
                None
            }
            None => None,
        }
    }

    async fn insert(&self, sid: Uuid, session: BffSession) {
        if self.max_entries == 0 {
            return;
        }
        let now = now_epoch_secs();
        let mut guard = self.sessions.write().await;
        guard.retain(|_, entry| !entry.is_expired(now));
        if session.is_expired(now) {
            guard.remove(&sid);
            return;
        }
        if !guard.contains_key(&sid)
            && guard.len() >= self.max_entries
            && let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_epoch_secs)
                .map(|(k, _)| *k)
        {
            guard.remove(&evict_key);
        }
        guard.insert(sid, session);
    }

    async fn remove(&self, sid: Uuid) -> Option<BffSession> {
        let now = now_epoch_secs();
        let removed = self.sessions.write().await.remove(&sid)?;
        if removed.is_expired(now) {
            None
        } else {
            Some(removed)
        }
    }

    async fn update_tokens(
        &self,
        sid: Uuid,
        access_token: String,
        refresh_token: Option<String>,
        scopes: Option<Vec<String>>,
    ) {
        let now = now_epoch_secs();
        let mut guard = self.sessions.write().await;
        let expired = guard.get(&sid).is_some_and(|entry| entry.is_expired(now));
        if expired {
            guard.remove(&sid);
            return;
        }
        if let Some(entry) = guard.get_mut(&sid) {
            entry.access_token = access_token;
            entry.refresh_token = refresh_token;
            if let Some(new_scopes) = scopes {
                entry.scopes = new_scopes;
            }
        }
    }
}

#[derive(Clone)]
enum ValkeyConnection {
    Standalone(ConnectionManager),
    Cluster(redis::cluster_async::ClusterConnection),
}

/// Valkey/Redis-backed session store for horizontally scaled BFF deployments.
#[derive(Clone)]
pub struct ValkeyBffSessionStore {
    conn: ValkeyConnection,
}

impl ValkeyBffSessionStore {
    pub async fn connect(url: &str, cluster: bool) -> Result<Self, String> {
        let conn = if cluster {
            let client = redis::cluster::ClusterClient::new(vec![url])
                .map_err(|e| format!("invalid BFF Valkey cluster URL: {e}"))?;
            let conn = tokio::time::timeout(VALKEY_OP_TIMEOUT, client.get_async_connection())
                .await
                .map_err(|_| "BFF Valkey cluster connection timed out".to_owned())?
                .map_err(|e| format!("BFF Valkey cluster connection failed: {e}"))?;
            ValkeyConnection::Cluster(conn)
        } else {
            let client =
                redis::Client::open(url).map_err(|e| format!("invalid BFF Valkey URL: {e}"))?;
            let config =
                ConnectionManagerConfig::new().set_response_timeout(Some(VALKEY_OP_TIMEOUT));
            let conn = ConnectionManager::new_with_config(client, config)
                .await
                .map_err(|e| format!("BFF Valkey connection failed: {e}"))?;
            ValkeyConnection::Standalone(conn)
        };
        Ok(Self { conn })
    }

    fn key(sid: Uuid) -> String {
        format!("{VALKEY_KEY_PREFIX}{sid}")
    }

    async fn execute<T: redis::FromRedisValue>(&self, cmd: &redis::Cmd) -> Result<T, String> {
        let request = async {
            match self.conn.clone() {
                ValkeyConnection::Standalone(mut conn) => cmd.query_async(&mut conn).await,
                ValkeyConnection::Cluster(mut conn) => cmd.query_async(&mut conn).await,
            }
        };
        tokio::time::timeout(VALKEY_OP_TIMEOUT, request)
            .await
            .map_err(|_| "BFF Valkey command timed out".to_owned())?
            .map_err(|e| format!("BFF Valkey command failed: {e}"))
    }
}

#[async_trait]
impl BffSessionStore for ValkeyBffSessionStore {
    async fn get(&self, sid: Uuid) -> Option<BffSession> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(Self::key(sid));
        let raw: Option<String> = match self.execute(&cmd).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, sid = %sid, "failed to load BFF session from Valkey");
                return None;
            }
        };
        let payload = raw?;
        let sess: BffSession = match serde_json::from_str(&payload) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, sid = %sid, "failed to deserialize BFF session from Valkey");
                return None;
            }
        };
        if sess.is_expired(now_epoch_secs()) {
            let mut del = redis::cmd("DEL");
            del.arg(Self::key(sid));
            let _ = self.execute::<i64>(&del).await;
            return None;
        }
        Some(sess)
    }

    async fn insert(&self, sid: Uuid, session: BffSession) {
        let now = now_epoch_secs();
        let ttl = session.expires_at_epoch_secs.saturating_sub(now);
        if ttl == 0 {
            let mut del = redis::cmd("DEL");
            del.arg(Self::key(sid));
            if let Err(e) = self.execute::<i64>(&del).await {
                tracing::warn!(error = %e, sid = %sid, "failed to delete expired BFF session from Valkey");
            }
            return;
        }
        let payload = match serde_json::to_string(&session) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, sid = %sid, "failed to serialize BFF session");
                return;
            }
        };
        let mut cmd = redis::cmd("SET");
        cmd.arg(Self::key(sid)).arg(payload).arg("EX").arg(ttl);
        if let Err(e) = self.execute::<()>(&cmd).await {
            tracing::warn!(error = %e, sid = %sid, "failed to store BFF session in Valkey");
        }
    }

    async fn remove(&self, sid: Uuid) -> Option<BffSession> {
        let mut cmd = redis::cmd("GETDEL");
        cmd.arg(Self::key(sid));
        let raw: Option<String> = match self.execute(&cmd).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, sid = %sid, "failed to remove BFF session from Valkey");
                return None;
            }
        };
        let payload = raw?;
        let sess: BffSession = serde_json::from_str(&payload).ok()?;
        if sess.is_expired(now_epoch_secs()) {
            None
        } else {
            Some(sess)
        }
    }

    async fn update_tokens(
        &self,
        sid: Uuid,
        access_token: String,
        refresh_token: Option<String>,
        scopes: Option<Vec<String>>,
    ) {
        let Some(mut sess) = self.get(sid).await else {
            return;
        };
        sess.access_token = access_token;
        sess.refresh_token = refresh_token;
        if let Some(new_scopes) = scopes {
            sess.scopes = new_scopes;
        }
        let now = now_epoch_secs();
        let ttl = sess.expires_at_epoch_secs.saturating_sub(now);
        if ttl == 0 {
            return;
        }
        let payload = match serde_json::to_string(&sess) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, sid = %sid, "failed to serialize BFF session");
                return;
            }
        };
        // Use XX so a concurrent logout/removal between GET and SET cannot resurrect the session.
        let mut cmd = redis::cmd("SET");
        cmd.arg(Self::key(sid))
            .arg(payload)
            .arg("XX")
            .arg("EX")
            .arg(ttl);
        if let Err(e) = self.execute::<Option<String>>(&cmd).await {
            tracing::warn!(error = %e, sid = %sid, "failed to update BFF session in Valkey");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn make_session(expires_at_epoch_secs: u64, access_token: &str) -> BffSession {
        BffSession {
            mode: ConsoleMode::Global,
            tenant: "dev".into(),
            scopes: vec!["rciam:admin".into()],
            access_token: access_token.into(),
            refresh_token: Some("rt-secret".into()),
            created_at_epoch_secs: expires_at_epoch_secs.saturating_sub(60),
            expires_at_epoch_secs,
        }
    }

    #[tokio::test]
    async fn in_memory_store_enforces_ttl_expiry() {
        let store = InMemoryBffSessionStore::new(10);
        let now = now_epoch_secs();

        let expired_id = Uuid::new_v4();
        store
            .insert(expired_id, make_session(now.saturating_sub(1), "expired"))
            .await;
        assert!(store.get(expired_id).await.is_none());
        assert_eq!(store.len().await, 0);

        let live_id = Uuid::new_v4();
        store.insert(live_id, make_session(now + 120, "live")).await;
        assert_eq!(store.get(live_id).await.unwrap().access_token, "live");

        // Force expiry directly in the map and confirm get() prunes it.
        store
            .sessions
            .write()
            .await
            .get_mut(&live_id)
            .unwrap()
            .expires_at_epoch_secs = now.saturating_sub(1);
        assert!(store.get(live_id).await.is_none());
        assert_eq!(store.len().await, 0);
    }

    #[tokio::test]
    async fn in_memory_store_evicts_expired_then_soonest_expiring_at_capacity() {
        let store = InMemoryBffSessionStore::new(2);
        let now = now_epoch_secs();

        let id_soon = Uuid::new_v4();
        let id_later = Uuid::new_v4();
        let id_newest = Uuid::new_v4();

        store.insert(id_soon, make_session(now + 60, "soon")).await;
        store
            .insert(id_later, make_session(now + 600, "later"))
            .await;
        assert_eq!(store.len().await, 2);

        // Inserting a 3rd entry evicts the soonest-expiring entry (`id_soon`).
        store
            .insert(id_newest, make_session(now + 300, "newest"))
            .await;
        assert_eq!(store.len().await, 2);
        assert!(store.get(id_soon).await.is_none());
        assert!(store.get(id_later).await.is_some());
        assert!(store.get(id_newest).await.is_some());

        // Expire `id_newest` directly; inserting a 4th should prune expired instead of evicting `id_later`.
        store
            .sessions
            .write()
            .await
            .get_mut(&id_newest)
            .unwrap()
            .expires_at_epoch_secs = now.saturating_sub(5);
        let id_fourth = Uuid::new_v4();
        store
            .insert(id_fourth, make_session(now + 900, "fourth"))
            .await;
        assert_eq!(store.len().await, 2);
        assert!(store.get(id_later).await.is_some());
        assert!(store.get(id_fourth).await.is_some());
        assert!(store.get(id_newest).await.is_none());
    }

    #[tokio::test]
    async fn in_memory_store_updates_and_removes_sessions() {
        let store = InMemoryBffSessionStore::new(10);
        let sid = Uuid::new_v4();
        let now = now_epoch_secs();
        store.insert(sid, make_session(now + 600, "tok-1")).await;

        store
            .update_tokens(
                sid,
                "tok-2".into(),
                Some("rt-2".into()),
                Some(vec!["openid".into()]),
            )
            .await;
        let updated = store.get(sid).await.unwrap();
        assert_eq!(updated.access_token, "tok-2");
        assert_eq!(updated.refresh_token.as_deref(), Some("rt-2"));
        assert_eq!(updated.scopes, vec!["openid"]);

        let dbg = format!("{updated:?}");
        assert!(!dbg.contains("tok-2"));
        assert!(!dbg.contains("rt-2"));
        assert!(dbg.contains("[REDACTED]"));

        let removed = store.remove(sid).await.unwrap();
        assert_eq!(removed.access_token, "tok-2");
        assert!(store.get(sid).await.is_none());
    }

    #[test]
    fn valkey_key_uses_expected_prefix() {
        let sid = Uuid::nil();
        assert_eq!(
            ValkeyBffSessionStore::key(sid),
            "rciam:bff:sess:00000000-0000-0000-0000-000000000000"
        );
    }
}
