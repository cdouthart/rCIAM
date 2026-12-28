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
const VALKEY_PKCE_PREFIX: &str = "rciam:bff:pkce:";
const VALKEY_REFRESH_LOCK_PREFIX: &str = "rciam:bff:refresh_lock:";
const VALKEY_REFRESH_LOCK_TTL_MS: u64 = 10_000;
const VALKEY_OP_TIMEOUT: Duration = Duration::from_secs(5);
const RELEASE_LOCK_LUA: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end";
pub const DEFAULT_MAX_PKCE_TRANSACTIONS: usize = 10_000;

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
    async fn insert(&self, sid: Uuid, session: BffSession) -> Result<(), String>;
    async fn remove(&self, sid: Uuid) -> Option<BffSession>;
    async fn update_tokens(
        &self,
        sid: Uuid,
        access_token: String,
        refresh_token: Option<String>,
        scopes: Option<Vec<String>>,
    );
    /// Attempts to acquire a distributed per-session refresh lock for multi-replica BFF safety.
    /// Returns `Ok(true)` if acquired, `Ok(false)` if another replica holds the lock.
    async fn try_acquire_refresh_lock(&self, _sid: Uuid, _owner: &str) -> Result<bool, String> {
        Ok(true)
    }
    /// Releases a previously acquired distributed refresh lock if still owned by `owner`.
    async fn release_refresh_lock(&self, _sid: Uuid, _owner: &str) {}
    async fn health_check(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Serializable OAuth/PKCE authorization transaction stored between `/bff/login` and `/bff/callback`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPkceTx {
    pub state: String,
    pub verifier: String,
    pub tenant: String,
    pub mode: ConsoleMode,
    pub return_to: String,
    pub expires_at_epoch_secs: u64,
}

impl fmt::Debug for StoredPkceTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPkceTx")
            .field("state", &"[REDACTED]")
            .field("verifier", &"[REDACTED]")
            .field("tenant", &self.tenant)
            .field("mode", &self.mode)
            .field("return_to", &self.return_to)
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .finish()
    }
}

impl StoredPkceTx {
    #[must_use]
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at_epoch_secs <= now
    }
}

#[async_trait]
pub trait BffPkceStore: Send + Sync {
    async fn insert(&self, tx_id: Uuid, tx: StoredPkceTx) -> Result<(), String>;
    async fn take(&self, tx_id: Uuid) -> Option<StoredPkceTx>;
    #[cfg(test)]
    async fn contains(&self, tx_id: Uuid) -> bool;
}

/// Bounded-capacity, TTL-enforcing in-memory PKCE transaction store.
pub struct InMemoryBffPkceStore {
    txs: RwLock<HashMap<Uuid, StoredPkceTx>>,
    max_entries: usize,
}

impl InMemoryBffPkceStore {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            txs: RwLock::new(HashMap::new()),
            max_entries,
        }
    }
}

impl Default for InMemoryBffPkceStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PKCE_TRANSACTIONS)
    }
}

#[async_trait]
impl BffPkceStore for InMemoryBffPkceStore {
    async fn insert(&self, tx_id: Uuid, tx: StoredPkceTx) -> Result<(), String> {
        let now = now_epoch_secs();
        let mut guard = self.txs.write().await;
        guard.retain(|_, entry| !entry.is_expired(now));
        if guard.len() >= self.max_entries
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_epoch_secs)
                .map(|(k, _)| *k)
        {
            guard.remove(&oldest_key);
        }
        guard.insert(tx_id, tx);
        Ok(())
    }

    async fn take(&self, tx_id: Uuid) -> Option<StoredPkceTx> {
        self.txs.write().await.remove(&tx_id)
    }

    #[cfg(test)]
    async fn contains(&self, tx_id: Uuid) -> bool {
        self.txs.read().await.contains_key(&tx_id)
    }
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

    async fn insert(&self, sid: Uuid, session: BffSession) -> Result<(), String> {
        if self.max_entries == 0 {
            return Ok(());
        }
        let now = now_epoch_secs();
        let mut guard = self.sessions.write().await;
        guard.retain(|_, entry| !entry.is_expired(now));
        if session.is_expired(now) {
            guard.remove(&sid);
            return Ok(());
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
        Ok(())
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

    async fn insert(&self, sid: Uuid, session: BffSession) -> Result<(), String> {
        let now = now_epoch_secs();
        let ttl = session.expires_at_epoch_secs.saturating_sub(now);
        if ttl == 0 {
            let mut del = redis::cmd("DEL");
            del.arg(Self::key(sid));
            if let Err(e) = self.execute::<i64>(&del).await {
                tracing::warn!(error = %e, sid = %sid, "failed to delete expired BFF session from Valkey");
            }
            return Ok(());
        }
        let payload = serde_json::to_string(&session)
            .map_err(|e| format!("failed to serialize BFF session: {e}"))?;
        let mut cmd = redis::cmd("SET");
        cmd.arg(Self::key(sid)).arg(payload).arg("EX").arg(ttl);
        self.execute::<()>(&cmd).await.map_err(|e| {
            tracing::warn!(error = %e, sid = %sid, "failed to store BFF session in Valkey");
            e
        })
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

    async fn try_acquire_refresh_lock(&self, sid: Uuid, owner: &str) -> Result<bool, String> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(format!("{VALKEY_REFRESH_LOCK_PREFIX}{sid}"))
            .arg(owner)
            .arg("NX")
            .arg("PX")
            .arg(VALKEY_REFRESH_LOCK_TTL_MS);
        let res: Option<String> = self.execute(&cmd).await?;
        Ok(res.as_deref() == Some("OK"))
    }

    async fn release_refresh_lock(&self, sid: Uuid, owner: &str) {
        let mut cmd = redis::cmd("EVAL");
        cmd.arg(RELEASE_LOCK_LUA)
            .arg(1)
            .arg(format!("{VALKEY_REFRESH_LOCK_PREFIX}{sid}"))
            .arg(owner);
        if let Err(e) = self.execute::<i64>(&cmd).await {
            tracing::warn!(error = %e, sid = %sid, "failed to release BFF refresh lock in Valkey");
        }
    }

    async fn health_check(&self) -> Result<(), String> {
        let cmd = redis::cmd("PING");
        let _: String = self.execute(&cmd).await?;
        Ok(())
    }
}

/// Valkey/Redis-backed single-use PKCE transaction store for stateless multi-replica BFF pods.
#[derive(Clone)]
pub struct ValkeyBffPkceStore {
    conn: ValkeyConnection,
}

impl ValkeyBffPkceStore {
    #[must_use]
    pub fn from_session_store(sessions: &ValkeyBffSessionStore) -> Self {
        Self {
            conn: sessions.conn.clone(),
        }
    }

    fn key(tx_id: Uuid) -> String {
        format!("{VALKEY_PKCE_PREFIX}{tx_id}")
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
            .map_err(|_| "BFF Valkey PKCE command timed out".to_owned())?
            .map_err(|e| format!("BFF Valkey PKCE command failed: {e}"))
    }
}

#[async_trait]
impl BffPkceStore for ValkeyBffPkceStore {
    async fn insert(&self, tx_id: Uuid, tx: StoredPkceTx) -> Result<(), String> {
        let now = now_epoch_secs();
        let ttl = tx.expires_at_epoch_secs.saturating_sub(now);
        if ttl == 0 {
            return Err("PKCE transaction already expired".to_owned());
        }
        let payload = serde_json::to_string(&tx)
            .map_err(|e| format!("failed to serialize BFF PKCE transaction: {e}"))?;
        let mut cmd = redis::cmd("SET");
        cmd.arg(Self::key(tx_id)).arg(payload).arg("EX").arg(ttl);
        self.execute::<()>(&cmd).await.map_err(|e| {
            tracing::warn!(error = %e, tx_id = %tx_id, "failed to store BFF PKCE transaction in Valkey");
            e
        })
    }

    async fn take(&self, tx_id: Uuid) -> Option<StoredPkceTx> {
        let mut cmd = redis::cmd("GETDEL");
        cmd.arg(Self::key(tx_id));
        let raw: Option<String> = match self.execute(&cmd).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, tx_id = %tx_id, "failed to consume BFF PKCE transaction from Valkey");
                return None;
            }
        };
        let payload = raw?;
        serde_json::from_str(&payload).ok()
    }

    #[cfg(test)]
    async fn contains(&self, tx_id: Uuid) -> bool {
        let mut cmd = redis::cmd("EXISTS");
        cmd.arg(Self::key(tx_id));
        self.execute::<i64>(&cmd).await.is_ok_and(|n| n > 0)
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
            .await
            .unwrap();
        assert!(store.get(expired_id).await.is_none());
        assert_eq!(store.len().await, 0);

        let live_id = Uuid::new_v4();
        store
            .insert(live_id, make_session(now + 120, "live"))
            .await
            .unwrap();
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

        store
            .insert(id_soon, make_session(now + 60, "soon"))
            .await
            .unwrap();
        store
            .insert(id_later, make_session(now + 600, "later"))
            .await
            .unwrap();
        assert_eq!(store.len().await, 2);

        // Inserting a 3rd entry evicts the soonest-expiring entry (`id_soon`).
        store
            .insert(id_newest, make_session(now + 300, "newest"))
            .await
            .unwrap();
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
            .await
            .unwrap();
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
        store
            .insert(sid, make_session(now + 600, "tok-1"))
            .await
            .unwrap();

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
        assert_eq!(
            ValkeyBffPkceStore::key(sid),
            "rciam:bff:pkce:00000000-0000-0000-0000-000000000000"
        );
    }

    #[tokio::test]
    async fn in_memory_pkce_store_is_single_use_and_bounded() {
        let store = InMemoryBffPkceStore::new(2);
        let now = now_epoch_secs();
        let make_tx = |exp| StoredPkceTx {
            state: "st".into(),
            verifier: "ver".into(),
            tenant: "acme".into(),
            mode: ConsoleMode::Tenant,
            return_to: "/t/acme/console".into(),
            expires_at_epoch_secs: exp,
        };

        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let id3 = Uuid::new_v4();
        store.insert(id1, make_tx(now + 60)).await.unwrap();
        store.insert(id2, make_tx(now + 300)).await.unwrap();
        store.insert(id3, make_tx(now + 120)).await.unwrap();
        assert!(!store.contains(id1).await);
        assert!(store.contains(id2).await);
        assert!(store.contains(id3).await);

        assert!(store.take(id2).await.is_some());
        assert!(store.take(id2).await.is_none());
    }
}
