//! Pure domain layer for rCIAM.
//!
//! Contains value objects ("Parse, Don't Validate"), domain entities,
//! typed domain errors, and async port traits. Zero HTTP, SQL, or
//! framework dependencies.

pub mod error;
pub mod models;
pub mod ports;
pub mod values;

pub use error::{DomainError, OAuthErrorCode};
pub use models::audit::{
    ActorRef, ActorType, AuditCategory, AuditDetails, AuditEvent, AuditEventDraft, AuditEventType,
    AuditOutcome, CorrelationContext, TenantRef,
};
pub use models::tenant::{Tenant, TenantSettings};
pub use ports::audit::{
    AuditEventHandler, AuditPublisher, AuditTransportConsumer, AuditTransportPublisher, PiiHasher,
    ShutdownSignal,
};
pub use ports::repositories::TenantRepository;
pub use values::ids::{ClientId, GroupId, KeyId, SessionId, TenantId, UserId};
pub use values::oauth::{GrantType, Scope, ScopeSet};
pub use values::web::{IssuerUrl, RedirectUri, TenantSlug};
