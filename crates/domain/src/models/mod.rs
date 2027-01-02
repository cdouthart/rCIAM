pub mod audit;
pub mod auth_context;
pub mod auth_flow;
pub mod client;
pub mod consent;
pub mod federation;
pub mod key;
pub mod mfa;
pub mod organization;
pub mod rbac;
pub mod resource;
pub mod security;
pub mod session;
pub mod tenant;
pub mod token;
pub mod token_contract;
pub mod user;
pub mod user_store;
pub mod webhook;

use std::collections::BTreeMap;

/// Multi-value key-value tags attached to users and identity providers for runtime selection.
pub type TagMap = BTreeMap<String, Vec<String>>;

/// Returns `true` when `entity_tags` satisfies every `(key, value)` constraint in `required`.
#[must_use]
pub fn tags_match_required(entity_tags: &TagMap, required: &BTreeMap<String, String>) -> bool {
    required.iter().all(|(k, v)| {
        entity_tags
            .get(k)
            .is_some_and(|vals| vals.iter().any(|item| item == v))
    })
}
