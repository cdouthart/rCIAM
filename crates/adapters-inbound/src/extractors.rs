use std::collections::HashMap;
use std::net::Ipv4Addr;

use axum::extract::{FromRef, FromRequestParts, Path};
use axum::http::header::HOST;
use axum::http::request::Parts;

use rciam_application::TenantService;
use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::values::web::TenantSlug;

use crate::error::AppError;

/// Extracts a candidate tenant subdomain slug from an HTTP `Host` header value.
///
/// Returns `None` for:
/// - Bracketed or unbracketed IPv6 literals (e.g. `[::1]:8080`, `[::1]`, `::1`)
/// - IPv4 literals (e.g. `127.0.0.1`, `127.0.0.1:8080`)
/// - Single-label or two-label hosts (e.g. `localhost`, `rciam-server:8080`, `example.com`)
/// - Malformed `Host` values (empty labels, invalid ports, numeric TLDs)
#[must_use]
pub fn extract_host_subdomain(host_header: &str) -> Option<&str> {
    let raw = host_header.trim();
    if raw.is_empty() || raw.starts_with('[') {
        return None;
    }

    // Strip optional `:port` only when there is a single colon followed by a valid u16 port.
    // Multiple colons indicate an unbracketed IPv6 literal -> return None.
    let host = match raw.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || port.contains(':') || port.parse::<u16>().is_err() {
                return None;
            }
            h
        }
        None => raw,
    };

    // Strip optional trailing FQDN dot (`acme.auth.example.com.`).
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 || labels.iter().any(|lbl| lbl.is_empty()) {
        return None;
    }

    // Valid DNS TLDs are never all-numeric (also guards partial IPv4 forms).
    if labels
        .last()
        .is_none_or(|tld| tld.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }

    let first = labels[0];
    if first.eq_ignore_ascii_case("localhost") {
        return None;
    }

    Some(first)
}

/// Extractor that resolves the active `Tenant` from either:
/// 1. Path parameter `/t/{tenant_slug}/...`, or
/// 2. Subdomain in the `Host` header (e.g. `acme.auth.example.com`).
#[derive(Debug, Clone)]
pub struct TenantContext(pub Tenant);

impl<S> FromRequestParts<S> for TenantContext
where
    S: Send + Sync,
    TenantService: FromRef<S>,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let path_slug = Path::<HashMap<String, String>>::from_request_parts(parts, state)
            .await
            .ok()
            .and_then(|Path(map)| map.get("tenant_slug").cloned());

        let slug = if let Some(raw_slug) = path_slug {
            TenantSlug::parse(raw_slug)?
        } else if let Some(host_val) = parts.headers.get(HOST).and_then(|v| v.to_str().ok()) {
            let subdomain = extract_host_subdomain(host_val).ok_or(DomainError::TenantNotFound)?;
            TenantSlug::parse(subdomain.to_ascii_lowercase())
                .map_err(|_| DomainError::TenantNotFound)?
        } else {
            return Err(AppError(DomainError::TenantNotFound));
        };

        let service = TenantService::from_ref(state);
        let tenant = service.resolve_active_by_slug(&slug).await?;
        Ok(Self(tenant))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_host_subdomain_rejects_ip_literals_and_bare_domains() {
        for host in [
            "",
            "   ",
            "[::1]",
            "[::1]:8080",
            "[2001:db8::1]:443",
            "::1",
            "2001:db8::1",
            "127.0.0.1",
            "127.0.0.1:8080",
            "10.0.0.5:9090",
            "localhost",
            "localhost:8080",
            "rciam-server",
            "rciam-server:8080",
            "example.com",
            "example.com:8443",
            "example.com.",
            "dev.localhost:8080",
            ".auth.example.com",
            "acme..example.com",
            "acme.auth.example.com:notaport",
        ] {
            assert_eq!(
                extract_host_subdomain(host),
                None,
                "expected None for Host: {host}"
            );
        }
    }

    #[test]
    fn extract_host_subdomain_accepts_three_or_more_label_dns_hosts() {
        assert_eq!(extract_host_subdomain("acme.auth.local"), Some("acme"));
        assert_eq!(extract_host_subdomain("acme.auth.local:8080"), Some("acme"));
        assert_eq!(
            extract_host_subdomain("acme.auth.example.com"),
            Some("acme")
        );
        assert_eq!(
            extract_host_subdomain("acme.auth.example.com:8443"),
            Some("acme")
        );
        assert_eq!(
            extract_host_subdomain("acme.auth.example.com."),
            Some("acme")
        );
        assert_eq!(
            extract_host_subdomain("tenant-1.us-east.auth.example.com"),
            Some("tenant-1")
        );
    }
}
