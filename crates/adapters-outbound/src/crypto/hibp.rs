use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use sha1::{Digest, Sha1};

use rciam_domain::ports::crypto::{BreachCheckResult, PasswordBreachChecker};

use crate::http_ssrf::{SsrfHttpClient, SsrfHttpRequest, SsrfPolicy};

/// Default Have I Been Pwned Pwned Passwords range API endpoint.
pub const DEFAULT_HIBP_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3600);
const DEFAULT_MAX_CACHE_ENTRIES: usize = 2048;
const MAX_HIBP_BODY_BYTES: usize = 512 * 1024;

type PrefixCacheEntry = (Vec<(String, u64)>, Instant);

/// Privacy-preserving breached-password checker using the HIBP k-anonymity range API.
///
/// Only the first 5 uppercase hex characters of the password's SHA-1 digest are sent
/// over the network (with `Add-Padding: true`). Suffix matching happens strictly locally
/// and candidate passwords or full hashes are never logged.
#[derive(Clone)]
pub struct HibpKAnonymityChecker {
    client: SsrfHttpClient,
    base_url: String,
    allow_localhost: bool,
    cache: Arc<RwLock<HashMap<String, PrefixCacheEntry>>>,
    cache_ttl: Duration,
    max_cache_entries: usize,
}

impl Default for HibpKAnonymityChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl HibpKAnonymityChecker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: SsrfHttpClient::new(),
            base_url: DEFAULT_HIBP_RANGE_URL.to_owned(),
            allow_localhost: false,
            cache: Arc::new(RwLock::new(HashMap::new())),
            cache_ttl: DEFAULT_CACHE_TTL,
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
        }
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        let mut url = base_url.into().trim().to_owned();
        if !url.is_empty() && !url.ends_with('/') {
            url.push('/');
        }
        if !url.is_empty() {
            self.base_url = url;
        }
        self
    }

    #[must_use]
    pub const fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }

    /// SHA-1 here is mandated by the Have I Been Pwned Pwned Passwords range API, which is keyed
    /// by the SHA-1 of the password. It is **not** used for password storage or authentication
    /// (those use Argon2); only the 5-char prefix ever leaves the process (k-anonymity), and the
    /// digest is never persisted or logged.
    fn sha1_upper_hex(input: &str) -> String {
        let digest = Sha1::digest(input.as_bytes());
        digest.iter().fold(String::with_capacity(40), |mut acc, b| {
            use std::fmt::Write;
            let _ = write!(acc, "{b:02X}");
            acc
        })
    }

    fn parse_range_body(body: &str) -> Vec<(String, u64)> {
        let mut entries = Vec::new();
        for line in body.lines() {
            let trimmed = line.trim();
            let Some((suffix, count_str)) = trimmed.split_once(':') else {
                continue;
            };
            let suffix = suffix.trim();
            let Ok(count) = count_str.trim().parse::<u64>() else {
                continue;
            };
            // HIBP `Add-Padding: true` inserts synthetic entries with count == 0.
            if count == 0 || suffix.is_empty() {
                continue;
            }
            entries.push((suffix.to_ascii_uppercase(), count));
        }
        entries
    }

    fn lookup_suffix(entries: &[(String, u64)], target_suffix: &str) -> BreachCheckResult {
        match entries
            .iter()
            .find(|(suffix, _)| suffix.eq_ignore_ascii_case(target_suffix))
        {
            Some((_, count)) if *count > 0 => BreachCheckResult::Breached { count: *count },
            _ => BreachCheckResult::NotBreached,
        }
    }

    fn get_cached(&self, prefix: &str) -> Option<Vec<(String, u64)>> {
        let now = Instant::now();
        let guard = self.cache.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(prefix)
            .filter(|(_, inserted_at)| now.saturating_duration_since(*inserted_at) < self.cache_ttl)
            .map(|(entries, _)| entries.clone())
    }

    fn insert_cache(&self, prefix: String, entries: Vec<(String, u64)>) {
        let now = Instant::now();
        let mut guard = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= self.max_cache_entries && !guard.contains_key(&prefix) {
            guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < self.cache_ttl);
            if guard.len() >= self.max_cache_entries
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(prefix, (entries, now));
    }
}

#[async_trait]
impl PasswordBreachChecker for HibpKAnonymityChecker {
    async fn check_password(
        &self,
        password: &SecretString,
        timeout: Duration,
    ) -> BreachCheckResult {
        let hex = Self::sha1_upper_hex(password.expose_secret());
        let (prefix, suffix) = hex.split_at(5);

        if let Some(cached) = self.get_cached(prefix) {
            return Self::lookup_suffix(&cached, suffix);
        }

        let url = format!("{}{prefix}", self.base_url);
        let policy = SsrfPolicy::strict()
            .with_allow_http(self.allow_localhost)
            .with_allow_localhost(self.allow_localhost)
            .with_reject_redirects(true)
            .with_timeout(timeout)
            .with_max_body_bytes(MAX_HIBP_BODY_BYTES);

        let req = SsrfHttpRequest {
            headers: vec![
                ("Add-Padding".into(), "true".into()),
                ("User-Agent".into(), "rCIAM-HIBP-Checker/1.0".into()),
            ],
            ..SsrfHttpRequest::get(url)
        };

        let resp = match self.client.send(req, &policy).await {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(prefix = %prefix, error = %err, "HIBP range query failed");
                return BreachCheckResult::Unavailable;
            }
        };

        if resp.status != StatusCode::OK {
            tracing::warn!(
                prefix = %prefix,
                status = resp.status.as_u16(),
                "HIBP range query returned non-200 status"
            );
            return BreachCheckResult::Unavailable;
        }

        let body = match String::from_utf8(resp.body) {
            Ok(text) => text,
            Err(err) => {
                tracing::warn!(prefix = %prefix, error = %err, "HIBP range response was not valid UTF-8");
                return BreachCheckResult::Unavailable;
            }
        };

        let entries = Self::parse_range_body(&body);
        let result = Self::lookup_suffix(&entries, suffix);
        self.insert_cache(prefix.to_owned(), entries);
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Unique throwaway test input; never a fixed credential.
    fn test_password(label: &str) -> String {
        format!("{label}-{}", uuid::Uuid::new_v4())
    }

    async fn spawn_mock_hibp(
        status: &str,
        body: String,
        delay: Duration,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<tokio::sync::Mutex<Vec<String>>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let hits_clone = hits.clone();
        let reqs_clone = requests.clone();
        let status_owned = status.to_owned();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
                hits_clone.fetch_add(1, Ordering::SeqCst);
                reqs_clone.lock().await.push(raw_req);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let resp = format!(
                    "HTTP/1.1 {status_owned}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        (format!("http://{addr}/range/"), hits, requests)
    }

    #[tokio::test]
    async fn hibp_checks_k_anonymity_prefix_padding_and_caches_responses() {
        // Fixed SHA-1 test vector (public, well-known): SHA-1("abc") = A9993E36...D89D.
        assert_eq!(
            HibpKAnonymityChecker::sha1_upper_hex("abc"),
            "A9993E364706816ABA3E25717850C26C9CD0D89D"
        );

        // Passwords are generated per run so no credential-like literal appears in tests.
        let breached = test_password("breached");
        let target_hex = HibpKAnonymityChecker::sha1_upper_hex(&breached);
        let prefix = target_hex[..5].to_owned();

        let zero_pad_hex = HibpKAnonymityChecker::sha1_upper_hex(&test_password("padding"));
        let body = format!(
            "{}:987654\r\n{}:0\r\n",
            &target_hex[5..],
            &zero_pad_hex[5..]
        );
        let (base_url, hits, reqs) = spawn_mock_hibp("200 OK", body, Duration::ZERO).await;

        let checker = HibpKAnonymityChecker::new()
            .with_base_url(base_url)
            .with_allow_localhost(true);

        // First call hits the mock server with only 5-char prefix and Add-Padding: true.
        let res = checker
            .check_password(
                &SecretString::from(breached.clone()),
                Duration::from_secs(2),
            )
            .await;
        assert_eq!(res, BreachCheckResult::Breached { count: 987_654 });
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let captured = reqs.lock().await;
        assert!(captured[0].starts_with(&format!("GET /range/{prefix} ")));
        assert!(
            captured[0]
                .to_ascii_lowercase()
                .contains("add-padding: true")
        );
        assert!(!captured[0].contains(&target_hex[5..]));
        drop(captured);

        // Second call with the same prefix uses the in-memory cache.
        let res2 = checker
            .check_password(
                &SecretString::from(breached.clone()),
                Duration::from_secs(2),
            )
            .await;
        assert_eq!(res2, BreachCheckResult::Breached { count: 987_654 });
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Clean password is not breached.
        let clean = checker
            .check_password(
                &SecretString::from(test_password("clean")),
                Duration::from_secs(2),
            )
            .await;
        assert_eq!(clean, BreachCheckResult::NotBreached);
    }

    #[tokio::test]
    async fn hibp_ignores_zero_count_padding_entries() {
        let pw = test_password("padtest");
        let hex = HibpKAnonymityChecker::sha1_upper_hex(&pw);
        let body = format!("{}:0\r\n", &hex[5..]);
        let (base_url, _, _) = spawn_mock_hibp("200 OK", body, Duration::ZERO).await;

        let checker = HibpKAnonymityChecker::new()
            .with_base_url(base_url)
            .with_allow_localhost(true);
        let res = checker
            .check_password(&SecretString::from(pw.clone()), Duration::from_secs(2))
            .await;
        assert_eq!(res, BreachCheckResult::NotBreached);
    }

    #[tokio::test]
    async fn hibp_returns_unavailable_on_http_error_or_timeout() {
        let (err_url, _, _) =
            spawn_mock_hibp("500 Internal Server Error", "boom".into(), Duration::ZERO).await;
        let checker = HibpKAnonymityChecker::new()
            .with_base_url(err_url)
            .with_allow_localhost(true);
        assert_eq!(
            checker
                .check_password(
                    &SecretString::from(test_password("unavailable")),
                    Duration::from_secs(2),
                )
                .await,
            BreachCheckResult::Unavailable
        );

        let (slow_url, _, _) =
            spawn_mock_hibp("200 OK", String::new(), Duration::from_millis(400)).await;
        let slow_checker = HibpKAnonymityChecker::new()
            .with_base_url(slow_url)
            .with_allow_localhost(true);
        assert_eq!(
            slow_checker
                .check_password(
                    &SecretString::from(test_password("unavailable")),
                    Duration::from_millis(80),
                )
                .await,
            BreachCheckResult::Unavailable
        );
    }
}
