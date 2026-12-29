use std::collections::HashSet;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ldap3::exop::PasswordModify;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use rciam_domain::error::DomainError;
use rciam_domain::models::user_store::{
    AuthenticatedStoreUser, LdapGroupResolutionMode, LdapPasswordResetMode, LdapTlsMode,
    LdapUserStoreConfig, PasswordResetCapability, UserStore, UserStoreTestResult,
};
use rciam_domain::ports::user_store::UserStoreProvider;

/// Escapes a value for safe interpolation into an RFC 4515 LDAP search filter.
#[must_use]
pub fn escape_ldap_filter_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'\\' => out.push_str("\\5c"),
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            0x00 => out.push_str("\\00"),
            _ => out.push(byte as char),
        }
    }
    out
}

/// Extracts the first `cn=...` RDN value from an LDAP DN string, or returns the raw value trimmed.
#[must_use]
pub fn extract_cn_from_dn(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(first_rdn) = trimmed.split(',').next() {
        let rdn = first_rdn.trim();
        if let Some((attr, val)) = rdn.split_once('=')
            && attr.trim().eq_ignore_ascii_case("cn")
            && !val.trim().is_empty()
        {
            return val.trim().to_owned();
        }
    }
    trimmed.to_owned()
}

fn render_filter(template: &str, escaped_value: &str) -> String {
    template.replace("{0}", escaped_value)
}

fn ldap_config(store: &UserStore) -> Result<&LdapUserStoreConfig, DomainError> {
    store.ldap.as_ref().ok_or_else(|| {
        DomainError::Validation(format!(
            "ldap config missing for user store '{}'",
            store.slug
        ))
    })
}

fn first_attr(entry: &SearchEntry, attr_name: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr_name))
        .and_then(|(_, vals)| vals.first().cloned())
        .filter(|v| !v.trim().is_empty())
}

fn all_attrs(entry: &SearchEntry, attr_name: &str) -> Vec<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr_name))
        .map(|(_, vals)| vals.clone())
        .unwrap_or_default()
}

#[derive(Clone)]
pub struct LdapUserStore {
    http: reqwest::Client,
}

impl Default for LdapUserStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LdapUserStore {
    #[must_use]
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { http }
    }

    async fn connect(&self, cfg: &LdapUserStoreConfig) -> Result<Ldap, DomainError> {
        let timeout = Duration::from_secs(cfg.connect_timeout_secs.clamp(1, 60));
        let mut settings = LdapConnSettings::new().set_conn_timeout(timeout);
        if cfg.tls_mode == LdapTlsMode::StartTls {
            settings = settings.set_starttls(true);
        }
        let (conn, ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
            .await
            .map_err(|e| DomainError::Internal(format!("ldap connect failed: {e}")))?;
        ldap3::drive!(conn);
        Ok(ldap)
    }

    async fn service_bind(&self, cfg: &LdapUserStoreConfig) -> Result<Ldap, DomainError> {
        let mut ldap = self.connect(cfg).await?;
        let bind_pass = cfg
            .bind_password
            .as_ref()
            .map(|s| s.expose_secret())
            .unwrap_or("");
        ldap.simple_bind(&cfg.bind_dn, bind_pass)
            .await
            .map_err(|e| DomainError::Internal(format!("ldap bind error: {e}")))?
            .success()
            .map_err(|e| DomainError::Internal(format!("ldap service bind rejected: {e}")))?;
        Ok(ldap)
    }

    fn requested_attrs(&self, cfg: &LdapUserStoreConfig) -> Vec<String> {
        let mut attrs = vec![
            cfg.external_id_attribute.clone(),
            cfg.username_attribute.clone(),
            cfg.email_attribute.clone(),
            cfg.display_name_attribute.clone(),
            "cn".into(),
            "entryUUID".into(),
            "uid".into(),
            "mail".into(),
        ];
        if matches!(
            cfg.group_resolution_mode,
            LdapGroupResolutionMode::MemberOfAttribute | LdapGroupResolutionMode::Both
        ) {
            attrs.push(cfg.member_of_attribute.clone());
        }
        for rule in &cfg.extra_attributes {
            if !rule.source_claim.trim().is_empty() {
                attrs.push(rule.source_claim.clone());
            }
        }
        let mut seen = HashSet::new();
        attrs.retain(|a| seen.insert(a.to_ascii_lowercase()));
        attrs
    }

    async fn resolve_groups(
        &self,
        ldap: &mut Ldap,
        cfg: &LdapUserStoreConfig,
        entry: &SearchEntry,
        username: Option<&str>,
    ) -> Result<Vec<String>, DomainError> {
        let mut groups: Vec<String> = Vec::new();
        let mut seen = HashSet::new();

        let mut push_group = |raw: &str| {
            let name = if cfg.extract_cn_from_dn {
                extract_cn_from_dn(raw)
            } else {
                raw.trim().to_owned()
            };
            if !name.is_empty() && seen.insert(name.clone()) {
                groups.push(name);
            }
        };

        if matches!(
            cfg.group_resolution_mode,
            LdapGroupResolutionMode::MemberOfAttribute | LdapGroupResolutionMode::Both
        ) {
            for val in all_attrs(entry, &cfg.member_of_attribute) {
                push_group(&val);
            }
        }

        if matches!(
            cfg.group_resolution_mode,
            LdapGroupResolutionMode::GroupSearchFilter | LdapGroupResolutionMode::Both
        ) && let (Some(base), Some(filter_tmpl)) = (
            cfg.group_search_base
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
            cfg.group_search_filter
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
        ) {
            let escaped_dn = escape_ldap_filter_value(&entry.dn);
            let escaped_uid = escape_ldap_filter_value(username.unwrap_or(""));
            let filter = filter_tmpl
                .replace("{dn}", &escaped_dn)
                .replace("{0}", &escaped_dn)
                .replace("{uid}", &escaped_uid);
            let (rs, _res) = ldap
                .search(
                    base,
                    Scope::Subtree,
                    &filter,
                    vec![cfg.group_name_attribute.as_str()],
                )
                .await
                .map_err(|e| DomainError::Internal(format!("ldap group search error: {e}")))?
                .success()
                .map_err(|e| DomainError::Internal(format!("ldap group search failed: {e}")))?;

            for g_item in rs {
                let g_entry = SearchEntry::construct(g_item);
                if let Some(g_name) = first_attr(&g_entry, &cfg.group_name_attribute) {
                    push_group(&g_name);
                }
            }
        }

        Ok(groups)
    }

    async fn find_entry_with_groups(
        &self,
        ldap: &mut Ldap,
        cfg: &LdapUserStoreConfig,
        identifier: &str,
    ) -> Result<Option<(String, AuthenticatedStoreUser)>, DomainError> {
        let escaped = escape_ldap_filter_value(identifier.trim());
        let filter = render_filter(&cfg.user_search_filter, &escaped);
        let attrs = self.requested_attrs(cfg);
        let attr_refs: Vec<&str> = attrs.iter().map(String::as_str).collect();

        let (rs, _res) = ldap
            .search(&cfg.user_search_base, Scope::Subtree, &filter, attr_refs)
            .await
            .map_err(|e| DomainError::Internal(format!("ldap user search error: {e}")))?
            .success()
            .map_err(|e| DomainError::Internal(format!("ldap user search failed: {e}")))?;

        let Some(raw_entry) = rs.into_iter().next() else {
            return Ok(None);
        };
        let entry = SearchEntry::construct(raw_entry);
        let dn = entry.dn.clone();

        let username =
            first_attr(&entry, &cfg.username_attribute).or_else(|| first_attr(&entry, "uid"));
        let external_id = first_attr(&entry, &cfg.external_id_attribute)
            .or_else(|| username.clone())
            .unwrap_or_else(|| dn.clone());
        let email = first_attr(&entry, &cfg.email_attribute).or_else(|| first_attr(&entry, "mail"));
        let display_name =
            first_attr(&entry, &cfg.display_name_attribute).or_else(|| first_attr(&entry, "cn"));

        let mut attributes = serde_json::Map::new();
        for rule in &cfg.extra_attributes {
            let vals = all_attrs(&entry, &rule.source_claim);
            if vals.len() == 1 {
                attributes.insert(
                    rule.target_attribute.clone(),
                    Value::String(vals[0].clone()),
                );
            } else if vals.len() > 1 {
                attributes.insert(
                    rule.target_attribute.clone(),
                    Value::Array(vals.into_iter().map(Value::String).collect()),
                );
            }
        }

        let groups = self
            .resolve_groups(ldap, cfg, &entry, username.as_deref())
            .await?;

        Ok(Some((
            dn,
            AuthenticatedStoreUser {
                external_id,
                username,
                email,
                display_name,
                enabled: true,
                attributes,
                groups,
            },
        )))
    }

    async fn reset_password_lldap_graphql(
        &self,
        cfg: &LdapUserStoreConfig,
        username: &str,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        let base_url = cfg
            .lldap_http_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::Validation("lldap_http_url is required for lldap_graphql reset".into())
            })?
            .trim_end_matches('/');
        let admin_user = cfg
            .lldap_admin_user
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("admin");
        let admin_pass = cfg
            .lldap_admin_password
            .as_ref()
            .map(|s| s.expose_secret())
            .unwrap_or("");

        // Authenticate to LLDAP simple login to obtain bearer JWT.
        let login_url = format!("{base_url}/auth/simple/login");
        let login_resp = self
            .http
            .post(&login_url)
            .json(&serde_json::json!({
                "username": admin_user,
                "password": admin_pass,
            }))
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("lldap login request failed: {e}")))?;

        if !login_resp.status().is_success() {
            return Err(DomainError::Internal(format!(
                "lldap admin login failed with HTTP {}",
                login_resp.status()
            )));
        }

        let login_body: Value = login_resp
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("lldap login json parse failed: {e}")))?;
        let token = login_body
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::Internal("lldap login response missing token".into()))?;

        // Call LLDAP password reset/update endpoint (supported in LLDAP REST/GraphQL).
        let reset_url = format!("{base_url}/api/graphql");
        let query = r#"mutation SetUserPassword($id: String!, $password: String!) {
            updateUser(user: { id: $id }) { ok }
            changePassword(userId: $id, newPassword: $password) { ok }
        }"#;
        let gql_resp = self
            .http
            .post(&reset_url)
            .bearer_auth(token)
            .json(&serde_json::json!({
                "query": query,
                "variables": {
                    "id": username,
                    "password": new_password.expose_secret(),
                }
            }))
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("lldap password reset failed: {e}")))?;

        if !gql_resp.status().is_success() {
            return Err(DomainError::Internal(format!(
                "lldap password reset failed with HTTP {}",
                gql_resp.status()
            )));
        }

        let body: Value = gql_resp
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("lldap graphql json parse failed: {e}")))?;
        if let Some(errors) = body.get("errors").and_then(Value::as_array)
            && !errors.is_empty()
        {
            return Err(DomainError::Internal(format!(
                "lldap password reset graphql error: {}",
                Value::Array(errors.clone())
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl UserStoreProvider for LdapUserStore {
    async fn authenticate(
        &self,
        store: &UserStore,
        identifier: &str,
        password: &SecretString,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
        let cfg = ldap_config(store)?;
        if password.expose_secret().is_empty() {
            return Ok(None);
        }

        let mut service_ldap = self.service_bind(cfg).await?;
        let found = self
            .find_entry_with_groups(&mut service_ldap, cfg, identifier)
            .await?;
        let _ = service_ldap.unbind().await;

        let Some((user_dn, user)) = found else {
            return Ok(None);
        };

        // Verify credentials by binding as the resolved user DN on a fresh connection.
        let mut user_ldap = self.connect(cfg).await?;
        let bind_res = user_ldap
            .simple_bind(&user_dn, password.expose_secret())
            .await
            .map_err(|e| DomainError::Internal(format!("ldap user bind error: {e}")))?;
        let _ = user_ldap.unbind().await;

        if bind_res.rc != 0 {
            return Ok(None);
        }

        Ok(Some(user))
    }

    async fn lookup_user(
        &self,
        store: &UserStore,
        identifier: &str,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
        let cfg = ldap_config(store)?;
        let mut service_ldap = self.service_bind(cfg).await?;
        let found = self
            .find_entry_with_groups(&mut service_ldap, cfg, identifier)
            .await?;
        let _ = service_ldap.unbind().await;
        Ok(found.map(|(_, user)| user))
    }

    fn password_reset_capability(&self, store: &UserStore) -> PasswordResetCapability {
        let Some(cfg) = store.ldap.as_ref() else {
            return PasswordResetCapability::Unsupported;
        };
        match cfg.password_reset_mode {
            LdapPasswordResetMode::Disabled => PasswordResetCapability::Unsupported,
            LdapPasswordResetMode::Rfc3062
            | LdapPasswordResetMode::UserPasswordModify
            | LdapPasswordResetMode::LldapGraphql => PasswordResetCapability::Writable,
            LdapPasswordResetMode::SelfServiceUrl => cfg
                .self_service_reset_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .map(|url| PasswordResetCapability::SelfServiceRedirect { url })
                .unwrap_or(PasswordResetCapability::Unsupported),
        }
    }

    async fn reset_password(
        &self,
        store: &UserStore,
        external_id: &str,
        username: Option<&str>,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        let cfg = ldap_config(store)?;
        let lookup_key = username.unwrap_or(external_id);

        match cfg.password_reset_mode {
            LdapPasswordResetMode::Disabled => Err(DomainError::Validation(
                "password reset is disabled for this LDAP user store".into(),
            )),
            LdapPasswordResetMode::SelfServiceUrl => Err(DomainError::Validation(
                "password reset for this LDAP user store uses an external self-service URL".into(),
            )),
            LdapPasswordResetMode::LldapGraphql => {
                self.reset_password_lldap_graphql(cfg, lookup_key, new_password)
                    .await
            }
            LdapPasswordResetMode::Rfc3062 => {
                let mut ldap = self.service_bind(cfg).await?;
                let found = self
                    .find_entry_with_groups(&mut ldap, cfg, lookup_key)
                    .await?;
                let Some((user_dn, _)) = found else {
                    let _ = ldap.unbind().await;
                    return Err(DomainError::NotFound(format!(
                        "ldap user '{lookup_key}' not found"
                    )));
                };
                let exop = PasswordModify {
                    user_id: Some(&user_dn),
                    old_pass: None,
                    new_pass: Some(new_password.expose_secret()),
                };
                let res = ldap
                    .extended(exop)
                    .await
                    .map_err(|e| DomainError::Internal(format!("ldap rfc3062 exop error: {e}")))?;
                let _ = ldap.unbind().await;
                res.1
                    .success()
                    .map_err(|e| DomainError::Internal(format!("ldap rfc3062 failed: {e}")))?;
                Ok(())
            }
            LdapPasswordResetMode::UserPasswordModify => {
                let mut ldap = self.service_bind(cfg).await?;
                let found = self
                    .find_entry_with_groups(&mut ldap, cfg, lookup_key)
                    .await?;
                let Some((user_dn, _)) = found else {
                    let _ = ldap.unbind().await;
                    return Err(DomainError::NotFound(format!(
                        "ldap user '{lookup_key}' not found"
                    )));
                };
                let mut vals = HashSet::new();
                vals.insert(new_password.expose_secret());
                let res = ldap
                    .modify(&user_dn, vec![Mod::Replace("userPassword", vals)])
                    .await
                    .map_err(|e| DomainError::Internal(format!("ldap modify error: {e}")))?;
                let _ = ldap.unbind().await;
                res.success()
                    .map_err(|e| DomainError::Internal(format!("ldap modify failed: {e}")))?;
                Ok(())
            }
        }
    }

    async fn test_connection(
        &self,
        store: &UserStore,
        test_identifier: Option<&str>,
    ) -> Result<UserStoreTestResult, DomainError> {
        let cfg = ldap_config(store)?;
        let started = Instant::now();
        let mut ldap = match self.service_bind(cfg).await {
            Ok(conn) => conn,
            Err(err) => {
                return Ok(UserStoreTestResult {
                    success: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: err.to_string(),
                    sample_user: None,
                    resolved_dn: None,
                });
            }
        };

        let mut sample_user = None;
        let mut resolved_dn = None;
        let mut message = "LDAP connection and service bind succeeded".to_owned();

        if let Some(id) = test_identifier.filter(|s| !s.trim().is_empty()) {
            match self.find_entry_with_groups(&mut ldap, cfg, id).await {
                Ok(Some((dn, user))) => {
                    message = format!(
                        "LDAP bind and lookup for '{}' succeeded ({} group(s) resolved)",
                        id,
                        user.groups.len()
                    );
                    resolved_dn = Some(dn);
                    sample_user = Some(user);
                }
                Ok(None) => {
                    message = format!("LDAP bind succeeded, but no user matched '{id}'");
                }
                Err(err) => {
                    let _ = ldap.unbind().await;
                    return Ok(UserStoreTestResult {
                        success: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: format!("LDAP bind succeeded, but lookup failed: {err}"),
                        sample_user: None,
                        resolved_dn: None,
                    });
                }
            }
        }

        let _ = ldap.unbind().await;
        Ok(UserStoreTestResult {
            success: true,
            latency_ms: started.elapsed().as_millis() as u64,
            message,
            sample_user,
            resolved_dn,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn escapes_rfc4515_filter_metacharacters() {
        assert_eq!(
            escape_ldap_filter_value("a*b(c)d\\e\0f"),
            "a\\2ab\\28c\\29d\\5ce\\00f"
        );
        assert_eq!(escape_ldap_filter_value("jdoe"), "jdoe");
    }

    #[test]
    fn extracts_cn_from_dn_or_returns_raw() {
        assert_eq!(
            extract_cn_from_dn("CN=Engineering,OU=Groups,DC=rciam,DC=local"),
            "Engineering"
        );
        assert_eq!(
            extract_cn_from_dn("cn=ldap-admins,ou=groups,dc=rciam,dc=local"),
            "ldap-admins"
        );
        assert_eq!(extract_cn_from_dn("plain-group"), "plain-group");
    }
}
