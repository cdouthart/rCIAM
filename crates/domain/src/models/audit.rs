use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::values::ids::{ClientId, GroupId, KeyId, OrganizationId, SessionId, TenantId, UserId};

/// High-level functional category for an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Identity,
    Authentication,
    Session,
    Token,
    Client,
    Federation,
    Mfa,
    Admin,
    Security,
}

impl AuditCategory {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Authentication => "authentication",
            Self::Session => "session",
            Self::Token => "token",
            Self::Client => "client",
            Self::Federation => "federation",
            Self::Mfa => "mfa",
            Self::Admin => "admin",
            Self::Security => "security",
        }
    }
}

impl fmt::Display for AuditCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of the audited interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

impl AuditOutcome {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
        }
    }
}

impl fmt::Display for AuditOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of the actor that initiated an audited interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    User,
    Client,
    Admin,
    System,
}

impl ActorType {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Client => "client",
            Self::Admin => "admin",
            Self::System => "system",
        }
    }
}

impl fmt::Display for ActorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Opaque reference to the actor performing an interaction (never plain-text PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorRef {
    pub actor_type: ActorType,
    /// Opaque identifier (e.g. UUID, client_id) or HMAC-SHA256 hash.
    pub actor_id: String,
}

impl ActorRef {
    #[must_use]
    pub fn new(actor_type: ActorType, actor_id: impl Into<String>) -> Self {
        Self {
            actor_type,
            actor_id: actor_id.into(),
        }
    }

    #[must_use]
    pub fn user(user_id: UserId) -> Self {
        Self::new(ActorType::User, user_id.to_string())
    }

    #[must_use]
    pub fn client(client_id: &ClientId) -> Self {
        Self::new(ActorType::Client, client_id.as_str())
    }

    #[must_use]
    pub fn admin(admin_id: impl Into<String>) -> Self {
        Self::new(ActorType::Admin, admin_id)
    }

    #[must_use]
    pub fn system(component: impl Into<String>) -> Self {
        Self::new(ActorType::System, component)
    }
}

/// Tenant context associated with an audit event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRef {
    pub tenant_id: Option<TenantId>,
    pub tenant_slug: Option<String>,
}

impl TenantRef {
    #[must_use]
    pub fn by_id(tenant_id: TenantId) -> Self {
        Self {
            tenant_id: Some(tenant_id),
            tenant_slug: None,
        }
    }

    #[must_use]
    pub fn new(tenant_id: Option<TenantId>, tenant_slug: Option<String>) -> Self {
        Self {
            tenant_id,
            tenant_slug,
        }
    }

    #[must_use]
    pub fn system() -> Self {
        Self::default()
    }
}

/// Distributed tracing and request correlation identifiers propagated across layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationContext {
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
    pub flow_id: Option<Uuid>,
    pub session_id: Option<SessionId>,
    pub client_id: Option<ClientId>,
}

impl CorrelationContext {
    /// Merges missing fields from `fallback` into `self` without overwriting populated fields.
    #[must_use]
    pub fn merge_with(self, fallback: &Self) -> Self {
        Self {
            request_id: self.request_id.or_else(|| fallback.request_id.clone()),
            trace_id: self.trace_id.or_else(|| fallback.trace_id.clone()),
            flow_id: self.flow_id.or(fallback.flow_id),
            session_id: self.session_id.or(fallback.session_id),
            client_id: self.client_id.or_else(|| fallback.client_id.clone()),
        }
    }
}

/// Granular dot-delimited audit event type taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuditEventType {
    // Identity
    #[serde(rename = "User.Created")]
    UserCreated,
    #[serde(rename = "User.Updated")]
    UserUpdated,
    #[serde(rename = "User.Deleted")]
    UserDeleted,
    #[serde(rename = "User.EmailVerified")]
    UserEmailVerified,
    #[serde(rename = "User.EmailVerificationResent")]
    UserEmailVerificationResent,
    #[serde(rename = "User.PasswordChanged")]
    UserPasswordChanged,
    #[serde(rename = "User.GroupsUpdated")]
    UserGroupsUpdated,
    #[serde(rename = "Group.Created")]
    GroupCreated,
    #[serde(rename = "Group.Updated")]
    GroupUpdated,
    #[serde(rename = "Group.Deleted")]
    GroupDeleted,

    // Authentication
    #[serde(rename = "Login.Success")]
    LoginSuccess,
    #[serde(rename = "Login.Failure")]
    LoginFailure,
    #[serde(rename = "Logout.Success")]
    LogoutSuccess,
    #[serde(rename = "AuthFlow.Started")]
    AuthFlowStarted,
    #[serde(rename = "AuthFlow.StepCompleted")]
    AuthFlowStepCompleted,
    #[serde(rename = "AuthFlow.StepFailed")]
    AuthFlowStepFailed,
    #[serde(rename = "AuthFlow.Completed")]
    AuthFlowCompleted,

    // MFA
    #[serde(rename = "Mfa.Enrolled")]
    MfaEnrolled,
    #[serde(rename = "Mfa.ChallengeSent")]
    MfaChallengeSent,
    #[serde(rename = "Mfa.ChallengeSuccess")]
    MfaChallengeSuccess,
    #[serde(rename = "Mfa.ChallengeFailure")]
    MfaChallengeFailure,

    // Session
    #[serde(rename = "Session.Created")]
    SessionCreated,
    #[serde(rename = "Session.Extended")]
    SessionExtended,
    #[serde(rename = "Session.Revoked")]
    SessionRevoked,

    // Token & OAuth
    #[serde(rename = "AuthorizationCode.Issued")]
    AuthorizationCodeIssued,
    #[serde(rename = "Par.Created")]
    ParCreated,
    #[serde(rename = "DeviceCode.Issued")]
    DeviceCodeIssued,
    #[serde(rename = "DeviceCode.Authorized")]
    DeviceCodeAuthorized,
    #[serde(rename = "AccessToken.Issued")]
    AccessTokenIssued,
    #[serde(rename = "AccessToken.Refresh")]
    AccessTokenRefresh,
    #[serde(rename = "IdToken.Issued")]
    IdTokenIssued,
    #[serde(rename = "Token.Revoked")]
    TokenRevoked,
    #[serde(rename = "Token.Introspected")]
    TokenIntrospected,
    #[serde(rename = "Token.ReplayDetected")]
    TokenReplayDetected,

    // Client
    #[serde(rename = "ClientAuth.Success")]
    ClientAuthSuccess,
    #[serde(rename = "ClientAuth.Failure")]
    ClientAuthFailure,
    #[serde(rename = "Client.Created")]
    ClientCreated,
    #[serde(rename = "Client.Updated")]
    ClientUpdated,
    #[serde(rename = "Client.SecretRotationWarningSent")]
    ClientSecretRotationWarningSent,
    #[serde(rename = "Client.SecretRotated")]
    ClientSecretRotated,

    // Federation
    #[serde(rename = "Federation.Initiated")]
    FederationInitiated,
    #[serde(rename = "Federation.Success")]
    FederationSuccess,
    #[serde(rename = "Federation.Failure")]
    FederationFailure,
    #[serde(rename = "Federation.LogoutReceived")]
    FederationLogoutReceived,
    #[serde(rename = "Federation.AccountLinked")]
    FederationAccountLinked,
    #[serde(rename = "Federation.AccountUnlinked")]
    FederationAccountUnlinked,

    // Admin
    #[serde(rename = "Tenant.Created")]
    TenantCreated,
    #[serde(rename = "Tenant.Updated")]
    TenantUpdated,
    #[serde(rename = "Key.Generated")]
    KeyGenerated,
    #[serde(rename = "Key.Rotated")]
    KeyRotated,
    #[serde(rename = "Key.Deactivated")]
    KeyDeactivated,
    #[serde(rename = "Idp.Created")]
    IdpCreated,
    #[serde(rename = "Idp.Updated")]
    IdpUpdated,
    #[serde(rename = "AuthFlowConfig.Created")]
    AuthFlowConfigCreated,
    #[serde(rename = "AuthFlowConfig.Updated")]
    AuthFlowConfigUpdated,
    #[serde(rename = "AuthFlowConfig.Deleted")]
    AuthFlowConfigDeleted,
    #[serde(rename = "TokenContract.Upserted")]
    TokenContractUpserted,
    #[serde(rename = "TokenContract.Deleted")]
    TokenContractDeleted,
    #[serde(rename = "Hooks.Updated")]
    HooksUpdated,
    #[serde(rename = "GlobalScope.Upserted")]
    GlobalScopeUpserted,
    #[serde(rename = "GlobalScope.Deleted")]
    GlobalScopeDeleted,
    #[serde(rename = "GlobalSettings.Updated")]
    GlobalSettingsUpdated,
    #[serde(rename = "Config.Imported")]
    ConfigImported,
    #[serde(rename = "UserStore.Created")]
    UserStoreCreated,
    #[serde(rename = "UserStore.Updated")]
    UserStoreUpdated,
    #[serde(rename = "UserStore.Deleted")]
    UserStoreDeleted,
    #[serde(rename = "UserStore.Tested")]
    UserStoreTested,
    #[serde(rename = "Webhook.Created")]
    WebhookCreated,
    #[serde(rename = "Webhook.Updated")]
    WebhookUpdated,
    #[serde(rename = "Webhook.Deleted")]
    WebhookDeleted,
    #[serde(rename = "Webhook.Tested")]
    WebhookTested,
    #[serde(rename = "Webhook.DeliveryRedriven")]
    WebhookDeliveryRedriven,
    // B2B Organizations
    #[serde(rename = "Organization.Created")]
    OrganizationCreated,
    #[serde(rename = "Organization.Updated")]
    OrganizationUpdated,
    #[serde(rename = "Organization.Deleted")]
    OrganizationDeleted,
    #[serde(rename = "Organization.MemberAdded")]
    OrganizationMemberAdded,
    #[serde(rename = "Organization.MemberUpdated")]
    OrganizationMemberUpdated,
    #[serde(rename = "Organization.MemberRemoved")]
    OrganizationMemberRemoved,
    #[serde(rename = "Organization.IdpBound")]
    OrganizationIdpBound,
    #[serde(rename = "Organization.IdpUnbound")]
    OrganizationIdpUnbound,
    #[serde(rename = "Organization.InvitationCreated")]
    OrganizationInvitationCreated,
    #[serde(rename = "Organization.InvitationAccepted")]
    OrganizationInvitationAccepted,
    #[serde(rename = "Organization.InvitationRevoked")]
    OrganizationInvitationRevoked,
    #[serde(rename = "Organization.HrdMatched")]
    OrganizationHrdMatched,
    // RBAC
    #[serde(rename = "Role.Created")]
    RoleCreated,
    #[serde(rename = "Role.Updated")]
    RoleUpdated,
    #[serde(rename = "Role.Deleted")]
    RoleDeleted,
    #[serde(rename = "Permission.Created")]
    PermissionCreated,
    #[serde(rename = "Permission.Deleted")]
    PermissionDeleted,
    #[serde(rename = "Role.AssignmentChanged")]
    RoleAssignmentChanged,
    #[serde(rename = "PasswordReset.Requested")]
    PasswordResetRequested,
    #[serde(rename = "PasswordReset.Completed")]
    PasswordResetCompleted,
    #[serde(rename = "UsernameReminder.Requested")]
    UsernameReminderRequested,
    #[serde(rename = "Mfa.RecoveryCodesGenerated")]
    MfaRecoveryCodesGenerated,
    #[serde(rename = "Mfa.RecoveryCodeUsed")]
    MfaRecoveryCodeUsed,

    // Unified Authenticator Lifecycle
    #[serde(rename = "Authenticator.Renamed")]
    AuthenticatorRenamed,
    #[serde(rename = "Authenticator.Suspended")]
    AuthenticatorSuspended,
    #[serde(rename = "Authenticator.Reactivated")]
    AuthenticatorReactivated,
    #[serde(rename = "Authenticator.Revoked")]
    AuthenticatorRevoked,
    #[serde(rename = "Authenticator.ReenrollmentRequired")]
    AuthenticatorReenrollmentRequired,
    #[serde(rename = "Authenticator.CounterAnomaly")]
    AuthenticatorCounterAnomaly,
    #[serde(rename = "EmailChange.Initiated")]
    EmailChangeInitiated,
    #[serde(rename = "EmailChange.Completed")]
    EmailChangeCompleted,
    #[serde(rename = "EnrollmentInvitation.Issued")]
    EnrollmentInvitationIssued,
    #[serde(rename = "RecoveryState.Entered")]
    RecoveryStateEntered,

    // Security
    #[serde(rename = "Hook.Rejected")]
    HookRejected,
    #[serde(rename = "RateLimit.Exceeded")]
    RateLimitExceeded,
    #[serde(rename = "Account.Locked")]
    AccountLocked,
    #[serde(rename = "Account.Unlocked")]
    AccountUnlocked,
    #[serde(rename = "Password.BreachDetected")]
    PasswordBreachDetected,
}

impl AuditEventType {
    /// Complete list of all audit event types in canonical taxonomy order.
    pub const ALL: &'static [Self] = &[
        // Identity
        Self::UserCreated,
        Self::UserUpdated,
        Self::UserDeleted,
        Self::UserEmailVerified,
        Self::UserEmailVerificationResent,
        Self::UserPasswordChanged,
        Self::UserGroupsUpdated,
        Self::GroupCreated,
        Self::GroupUpdated,
        Self::GroupDeleted,
        // Authentication
        Self::LoginSuccess,
        Self::LoginFailure,
        Self::LogoutSuccess,
        Self::AuthFlowStarted,
        Self::AuthFlowStepCompleted,
        Self::AuthFlowStepFailed,
        Self::AuthFlowCompleted,
        // MFA
        Self::MfaEnrolled,
        Self::MfaChallengeSent,
        Self::MfaChallengeSuccess,
        Self::MfaChallengeFailure,
        // Session
        Self::SessionCreated,
        Self::SessionExtended,
        Self::SessionRevoked,
        // Token & OAuth
        Self::AuthorizationCodeIssued,
        Self::ParCreated,
        Self::DeviceCodeIssued,
        Self::DeviceCodeAuthorized,
        Self::AccessTokenIssued,
        Self::AccessTokenRefresh,
        Self::IdTokenIssued,
        Self::TokenRevoked,
        Self::TokenIntrospected,
        Self::TokenReplayDetected,
        // Client
        Self::ClientAuthSuccess,
        Self::ClientAuthFailure,
        Self::ClientCreated,
        Self::ClientUpdated,
        Self::ClientSecretRotationWarningSent,
        Self::ClientSecretRotated,
        // Federation
        Self::FederationInitiated,
        Self::FederationSuccess,
        Self::FederationFailure,
        Self::FederationLogoutReceived,
        Self::FederationAccountLinked,
        Self::FederationAccountUnlinked,
        // Admin
        Self::TenantCreated,
        Self::TenantUpdated,
        Self::KeyGenerated,
        Self::KeyRotated,
        Self::KeyDeactivated,
        Self::IdpCreated,
        Self::IdpUpdated,
        Self::AuthFlowConfigCreated,
        Self::AuthFlowConfigUpdated,
        Self::AuthFlowConfigDeleted,
        Self::TokenContractUpserted,
        Self::TokenContractDeleted,
        Self::HooksUpdated,
        Self::GlobalScopeUpserted,
        Self::GlobalScopeDeleted,
        Self::GlobalSettingsUpdated,
        Self::ConfigImported,
        Self::UserStoreCreated,
        Self::UserStoreUpdated,
        Self::UserStoreDeleted,
        Self::UserStoreTested,
        Self::WebhookCreated,
        Self::WebhookUpdated,
        Self::WebhookDeleted,
        Self::WebhookTested,
        Self::WebhookDeliveryRedriven,
        // B2B Organizations
        Self::OrganizationCreated,
        Self::OrganizationUpdated,
        Self::OrganizationDeleted,
        Self::OrganizationMemberAdded,
        Self::OrganizationMemberUpdated,
        Self::OrganizationMemberRemoved,
        Self::OrganizationIdpBound,
        Self::OrganizationIdpUnbound,
        Self::OrganizationInvitationCreated,
        Self::OrganizationInvitationAccepted,
        Self::OrganizationInvitationRevoked,
        Self::OrganizationHrdMatched,
        // RBAC
        Self::RoleCreated,
        Self::RoleUpdated,
        Self::RoleDeleted,
        Self::PermissionCreated,
        Self::PermissionDeleted,
        Self::RoleAssignmentChanged,
        // Identity recovery & email change
        Self::PasswordResetRequested,
        Self::PasswordResetCompleted,
        Self::UsernameReminderRequested,
        Self::EmailChangeInitiated,
        Self::EmailChangeCompleted,
        // MFA recovery & unified authenticator lifecycle
        Self::MfaRecoveryCodesGenerated,
        Self::MfaRecoveryCodeUsed,
        Self::AuthenticatorRenamed,
        Self::AuthenticatorSuspended,
        Self::AuthenticatorReactivated,
        Self::AuthenticatorRevoked,
        Self::AuthenticatorReenrollmentRequired,
        Self::AuthenticatorCounterAnomaly,
        Self::EnrollmentInvitationIssued,
        Self::RecoveryStateEntered,
        // Security
        Self::HookRejected,
        Self::RateLimitExceeded,
        Self::AccountLocked,
        Self::AccountUnlocked,
        Self::PasswordBreachDetected,
    ];

    /// Parses a dot-delimited wire string into an [`AuditEventType`].
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|ev| ev.as_str() == value)
    }

    /// Returns distinct wildcard prefix patterns (e.g. `"User.*"`, `"Login.*"`) derived from [`Self::ALL`].
    #[must_use]
    pub fn wildcard_prefixes() -> Vec<String> {
        let mut prefixes = Vec::new();
        for ev in Self::ALL {
            if let Some((prefix, _)) = ev.as_str().split_once('.') {
                let pattern = format!("{prefix}.*");
                if !prefixes.contains(&pattern) {
                    prefixes.push(pattern);
                }
            }
        }
        prefixes
    }

    /// Returns the dot-delimited wire string for this event type.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UserCreated => "User.Created",
            Self::UserUpdated => "User.Updated",
            Self::UserDeleted => "User.Deleted",
            Self::UserEmailVerified => "User.EmailVerified",
            Self::UserEmailVerificationResent => "User.EmailVerificationResent",
            Self::UserPasswordChanged => "User.PasswordChanged",
            Self::UserGroupsUpdated => "User.GroupsUpdated",
            Self::GroupCreated => "Group.Created",
            Self::GroupUpdated => "Group.Updated",
            Self::GroupDeleted => "Group.Deleted",
            Self::LoginSuccess => "Login.Success",
            Self::LoginFailure => "Login.Failure",
            Self::LogoutSuccess => "Logout.Success",
            Self::AuthFlowStarted => "AuthFlow.Started",
            Self::AuthFlowStepCompleted => "AuthFlow.StepCompleted",
            Self::AuthFlowStepFailed => "AuthFlow.StepFailed",
            Self::AuthFlowCompleted => "AuthFlow.Completed",
            Self::MfaEnrolled => "Mfa.Enrolled",
            Self::MfaChallengeSent => "Mfa.ChallengeSent",
            Self::MfaChallengeSuccess => "Mfa.ChallengeSuccess",
            Self::MfaChallengeFailure => "Mfa.ChallengeFailure",
            Self::SessionCreated => "Session.Created",
            Self::SessionExtended => "Session.Extended",
            Self::SessionRevoked => "Session.Revoked",
            Self::AuthorizationCodeIssued => "AuthorizationCode.Issued",
            Self::ParCreated => "Par.Created",
            Self::DeviceCodeIssued => "DeviceCode.Issued",
            Self::DeviceCodeAuthorized => "DeviceCode.Authorized",
            Self::AccessTokenIssued => "AccessToken.Issued",
            Self::AccessTokenRefresh => "AccessToken.Refresh",
            Self::IdTokenIssued => "IdToken.Issued",
            Self::TokenRevoked => "Token.Revoked",
            Self::TokenIntrospected => "Token.Introspected",
            Self::TokenReplayDetected => "Token.ReplayDetected",
            Self::ClientAuthSuccess => "ClientAuth.Success",
            Self::ClientAuthFailure => "ClientAuth.Failure",
            Self::ClientCreated => "Client.Created",
            Self::ClientUpdated => "Client.Updated",
            Self::ClientSecretRotationWarningSent => "Client.SecretRotationWarningSent",
            Self::ClientSecretRotated => "Client.SecretRotated",
            Self::FederationInitiated => "Federation.Initiated",
            Self::FederationSuccess => "Federation.Success",
            Self::FederationFailure => "Federation.Failure",
            Self::FederationLogoutReceived => "Federation.LogoutReceived",
            Self::FederationAccountLinked => "Federation.AccountLinked",
            Self::FederationAccountUnlinked => "Federation.AccountUnlinked",
            Self::TenantCreated => "Tenant.Created",
            Self::TenantUpdated => "Tenant.Updated",
            Self::KeyGenerated => "Key.Generated",
            Self::KeyRotated => "Key.Rotated",
            Self::KeyDeactivated => "Key.Deactivated",
            Self::IdpCreated => "Idp.Created",
            Self::IdpUpdated => "Idp.Updated",
            Self::AuthFlowConfigCreated => "AuthFlowConfig.Created",
            Self::AuthFlowConfigUpdated => "AuthFlowConfig.Updated",
            Self::AuthFlowConfigDeleted => "AuthFlowConfig.Deleted",
            Self::TokenContractUpserted => "TokenContract.Upserted",
            Self::TokenContractDeleted => "TokenContract.Deleted",
            Self::HooksUpdated => "Hooks.Updated",
            Self::GlobalScopeUpserted => "GlobalScope.Upserted",
            Self::GlobalScopeDeleted => "GlobalScope.Deleted",
            Self::GlobalSettingsUpdated => "GlobalSettings.Updated",
            Self::ConfigImported => "Config.Imported",
            Self::UserStoreCreated => "UserStore.Created",
            Self::UserStoreUpdated => "UserStore.Updated",
            Self::UserStoreDeleted => "UserStore.Deleted",
            Self::UserStoreTested => "UserStore.Tested",
            Self::WebhookCreated => "Webhook.Created",
            Self::WebhookUpdated => "Webhook.Updated",
            Self::WebhookDeleted => "Webhook.Deleted",
            Self::WebhookTested => "Webhook.Tested",
            Self::WebhookDeliveryRedriven => "Webhook.DeliveryRedriven",
            Self::OrganizationCreated => "Organization.Created",
            Self::OrganizationUpdated => "Organization.Updated",
            Self::OrganizationDeleted => "Organization.Deleted",
            Self::OrganizationMemberAdded => "Organization.MemberAdded",
            Self::OrganizationMemberUpdated => "Organization.MemberUpdated",
            Self::OrganizationMemberRemoved => "Organization.MemberRemoved",
            Self::OrganizationIdpBound => "Organization.IdpBound",
            Self::OrganizationIdpUnbound => "Organization.IdpUnbound",
            Self::OrganizationInvitationCreated => "Organization.InvitationCreated",
            Self::OrganizationInvitationAccepted => "Organization.InvitationAccepted",
            Self::OrganizationInvitationRevoked => "Organization.InvitationRevoked",
            Self::OrganizationHrdMatched => "Organization.HrdMatched",
            Self::RoleCreated => "Role.Created",
            Self::RoleUpdated => "Role.Updated",
            Self::RoleDeleted => "Role.Deleted",
            Self::PermissionCreated => "Permission.Created",
            Self::PermissionDeleted => "Permission.Deleted",
            Self::RoleAssignmentChanged => "Role.AssignmentChanged",
            Self::PasswordResetRequested => "PasswordReset.Requested",
            Self::PasswordResetCompleted => "PasswordReset.Completed",
            Self::UsernameReminderRequested => "UsernameReminder.Requested",
            Self::MfaRecoveryCodesGenerated => "Mfa.RecoveryCodesGenerated",
            Self::MfaRecoveryCodeUsed => "Mfa.RecoveryCodeUsed",
            Self::AuthenticatorRenamed => "Authenticator.Renamed",
            Self::AuthenticatorSuspended => "Authenticator.Suspended",
            Self::AuthenticatorReactivated => "Authenticator.Reactivated",
            Self::AuthenticatorRevoked => "Authenticator.Revoked",
            Self::AuthenticatorReenrollmentRequired => "Authenticator.ReenrollmentRequired",
            Self::AuthenticatorCounterAnomaly => "Authenticator.CounterAnomaly",
            Self::EmailChangeInitiated => "EmailChange.Initiated",
            Self::EmailChangeCompleted => "EmailChange.Completed",
            Self::EnrollmentInvitationIssued => "EnrollmentInvitation.Issued",
            Self::RecoveryStateEntered => "RecoveryState.Entered",
            Self::HookRejected => "Hook.Rejected",
            Self::RateLimitExceeded => "RateLimit.Exceeded",
            Self::AccountLocked => "Account.Locked",
            Self::AccountUnlocked => "Account.Unlocked",
            Self::PasswordBreachDetected => "Password.BreachDetected",
        }
    }

    /// Returns the canonical `AuditCategory` for this event type.
    #[must_use]
    pub const fn category(&self) -> AuditCategory {
        match self {
            Self::UserCreated
            | Self::UserUpdated
            | Self::UserDeleted
            | Self::UserEmailVerified
            | Self::UserEmailVerificationResent
            | Self::UserPasswordChanged
            | Self::UserGroupsUpdated
            | Self::GroupCreated
            | Self::GroupUpdated
            | Self::GroupDeleted => AuditCategory::Identity,

            Self::LoginSuccess
            | Self::LoginFailure
            | Self::LogoutSuccess
            | Self::AuthFlowStarted
            | Self::AuthFlowStepCompleted
            | Self::AuthFlowStepFailed
            | Self::AuthFlowCompleted => AuditCategory::Authentication,

            Self::MfaEnrolled
            | Self::MfaChallengeSent
            | Self::MfaChallengeSuccess
            | Self::MfaChallengeFailure => AuditCategory::Mfa,

            Self::SessionCreated | Self::SessionExtended | Self::SessionRevoked => {
                AuditCategory::Session
            }

            Self::AuthorizationCodeIssued
            | Self::ParCreated
            | Self::DeviceCodeIssued
            | Self::DeviceCodeAuthorized
            | Self::AccessTokenIssued
            | Self::AccessTokenRefresh
            | Self::IdTokenIssued
            | Self::TokenRevoked
            | Self::TokenIntrospected
            | Self::TokenReplayDetected => AuditCategory::Token,

            Self::ClientAuthSuccess
            | Self::ClientAuthFailure
            | Self::ClientCreated
            | Self::ClientUpdated
            | Self::ClientSecretRotationWarningSent
            | Self::ClientSecretRotated => AuditCategory::Client,

            Self::FederationInitiated
            | Self::FederationSuccess
            | Self::FederationFailure
            | Self::FederationLogoutReceived
            | Self::FederationAccountLinked
            | Self::FederationAccountUnlinked => AuditCategory::Federation,

            Self::TenantCreated
            | Self::TenantUpdated
            | Self::KeyGenerated
            | Self::KeyRotated
            | Self::KeyDeactivated
            | Self::IdpCreated
            | Self::IdpUpdated
            | Self::AuthFlowConfigCreated
            | Self::AuthFlowConfigUpdated
            | Self::AuthFlowConfigDeleted
            | Self::TokenContractUpserted
            | Self::TokenContractDeleted
            | Self::HooksUpdated
            | Self::GlobalScopeUpserted
            | Self::GlobalScopeDeleted
            | Self::GlobalSettingsUpdated
            | Self::ConfigImported
            | Self::UserStoreCreated
            | Self::UserStoreUpdated
            | Self::UserStoreDeleted
            | Self::UserStoreTested
            | Self::WebhookCreated
            | Self::WebhookUpdated
            | Self::WebhookDeleted
            | Self::WebhookTested
            | Self::WebhookDeliveryRedriven
            | Self::OrganizationCreated
            | Self::OrganizationUpdated
            | Self::OrganizationDeleted
            | Self::OrganizationMemberAdded
            | Self::OrganizationMemberUpdated
            | Self::OrganizationMemberRemoved
            | Self::OrganizationIdpBound
            | Self::OrganizationIdpUnbound
            | Self::OrganizationInvitationCreated
            | Self::OrganizationInvitationAccepted
            | Self::OrganizationInvitationRevoked
            | Self::RoleCreated
            | Self::RoleUpdated
            | Self::RoleDeleted
            | Self::PermissionCreated
            | Self::PermissionDeleted
            | Self::RoleAssignmentChanged => AuditCategory::Admin,

            Self::OrganizationHrdMatched => AuditCategory::Authentication,

            Self::PasswordResetRequested
            | Self::PasswordResetCompleted
            | Self::UsernameReminderRequested => AuditCategory::Identity,

            Self::MfaRecoveryCodesGenerated
            | Self::MfaRecoveryCodeUsed
            | Self::AuthenticatorRenamed
            | Self::AuthenticatorSuspended
            | Self::AuthenticatorReactivated
            | Self::AuthenticatorRevoked
            | Self::AuthenticatorReenrollmentRequired
            | Self::AuthenticatorCounterAnomaly
            | Self::EnrollmentInvitationIssued
            | Self::RecoveryStateEntered => AuditCategory::Mfa,

            Self::EmailChangeInitiated | Self::EmailChangeCompleted => AuditCategory::Identity,

            Self::HookRejected
            | Self::RateLimitExceeded
            | Self::AccountLocked
            | Self::AccountUnlocked
            | Self::PasswordBreachDetected => AuditCategory::Security,
        }
    }
}

impl fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source that triggered user creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserCreationSource {
    Admin,
    Registration,
    Jit,
    Bootstrap,
}

/// Authentication mechanism used in a login attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginMethod {
    Password,
    Passkey,
    Federated,
    Flow,
}

/// Scope of a logout operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogoutScope {
    Local,
    FederatedSlo,
}

/// MFA factor type for audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaFactor {
    Totp,
    Passkey,
    EmailOtp,
    RecoveryCode,
}

/// Initiator of a session revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRevokedBy {
    Admin,
    User,
    Security,
}

/// Source that triggered OAuth client creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCreationSource {
    Admin,
    Dcr,
    Cimd,
}

/// Strongly typed, PII-free structured details for each audit event type.
///
/// Plain-text emails, names, IP addresses, passwords, secrets, and raw tokens
/// must never be stored in any variant. Unknown principals and IPs are represented
/// via HMAC-SHA256 `principal_hash` values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum AuditDetails {
    // Identity
    UserCreated {
        user_id: UserId,
        source: UserCreationSource,
        email_verified: bool,
    },
    UserUpdated {
        user_id: UserId,
        changed_fields: Vec<String>,
    },
    UserDeleted {
        user_id: UserId,
    },
    UserEmailVerified {
        user_id: UserId,
    },
    UserEmailVerificationResent {
        user_id: UserId,
    },
    UserPasswordChanged {
        user_id: UserId,
    },
    UserGroupsUpdated {
        user_id: UserId,
        group_ids: Vec<GroupId>,
    },
    GroupCreated {
        group_id: GroupId,
        group_name: String,
    },
    GroupUpdated {
        group_id: GroupId,
        group_name: String,
    },
    GroupDeleted {
        group_id: GroupId,
    },

    // Authentication
    LoginSuccess {
        user_id: UserId,
        method: LoginMethod,
        mfa_required: bool,
    },
    LoginFailure {
        user_id: Option<UserId>,
        principal_hash: Option<String>,
        reason_code: String,
        method: LoginMethod,
    },
    LogoutSuccess {
        user_id: UserId,
        session_id: Option<SessionId>,
        scope: LogoutScope,
    },
    AuthFlowStarted {
        flow_id: Uuid,
        flow_slug: String,
        client_id: Option<ClientId>,
    },
    AuthFlowStepCompleted {
        flow_id: Uuid,
        step_id: String,
        step_kind: String,
    },
    AuthFlowStepFailed {
        flow_id: Uuid,
        step_id: String,
        reason_code: String,
    },
    AuthFlowCompleted {
        flow_id: Uuid,
        user_id: UserId,
    },

    // MFA
    MfaEnrolled {
        user_id: UserId,
        factor: MfaFactor,
    },
    MfaChallengeSent {
        user_id: UserId,
        factor: MfaFactor,
    },
    MfaChallengeSuccess {
        user_id: UserId,
        factor: MfaFactor,
    },
    MfaChallengeFailure {
        user_id: UserId,
        factor: MfaFactor,
        reason_code: String,
    },

    // Session
    SessionCreated {
        session_id: SessionId,
        user_id: UserId,
        ttl_secs: u64,
    },
    SessionExtended {
        session_id: SessionId,
        user_id: UserId,
        new_expires_at: DateTime<Utc>,
    },
    SessionRevoked {
        session_id: SessionId,
        user_id: UserId,
        revoked_by: SessionRevokedBy,
    },

    // Token & OAuth
    AuthorizationCodeIssued {
        client_id: ClientId,
        user_id: UserId,
        scopes: Vec<String>,
        pkce_used: bool,
        dpop_used: bool,
    },
    ParCreated {
        client_id: ClientId,
        scopes: Vec<String>,
    },
    DeviceCodeIssued {
        client_id: ClientId,
        scopes: Vec<String>,
    },
    DeviceCodeAuthorized {
        client_id: ClientId,
        user_id: UserId,
    },
    AccessTokenIssued {
        client_id: ClientId,
        user_id: Option<UserId>,
        grant_type: String,
        scopes: Vec<String>,
        dpop_bound: bool,
    },
    AccessTokenRefresh {
        client_id: ClientId,
        user_id: UserId,
        scopes: Vec<String>,
        rotated: bool,
    },
    IdTokenIssued {
        client_id: ClientId,
        user_id: UserId,
        encrypted: bool,
    },
    TokenRevoked {
        client_id: ClientId,
        token_type_hint: Option<String>,
    },
    TokenIntrospected {
        client_id: ClientId,
        active: bool,
    },
    TokenReplayDetected {
        client_id: ClientId,
        user_id: UserId,
        token_family_id: Uuid,
    },

    // Client
    ClientAuthSuccess {
        client_id: ClientId,
        auth_method: String,
    },
    ClientAuthFailure {
        client_id: Option<ClientId>,
        auth_method: String,
        reason_code: String,
    },
    ClientCreated {
        client_id: ClientId,
        kind: String,
        source: ClientCreationSource,
    },
    ClientUpdated {
        client_id: ClientId,
    },
    ClientSecretRotationWarningSent {
        client_id: ClientId,
        policy: String,
        rotation_due_at: DateTime<Utc>,
    },
    ClientSecretRotated {
        client_id: ClientId,
        policy: String,
        trigger: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_rotation_at: Option<DateTime<Utc>>,
        webhook_dispatched: bool,
        email_notified: bool,
    },

    // Federation
    FederationInitiated {
        idp_id: Uuid,
        protocol: String,
    },
    FederationSuccess {
        idp_id: Uuid,
        protocol: String,
        user_id: UserId,
        jit_provisioned: bool,
    },
    FederationFailure {
        idp_id: Uuid,
        protocol: String,
        reason_code: String,
    },
    FederationLogoutReceived {
        idp_id: Uuid,
        session_id: Option<SessionId>,
    },
    FederationAccountLinked {
        idp_id: Uuid,
        user_id: UserId,
        external_subject: String,
        link_method: String,
    },
    FederationAccountUnlinked {
        idp_id: Uuid,
        user_id: UserId,
        external_subject: String,
        unlinked_by: String,
    },

    // Admin
    TenantCreated {
        tenant_id: TenantId,
        tenant_slug: String,
    },
    TenantUpdated {
        tenant_id: TenantId,
        tenant_slug: String,
    },
    KeyGenerated {
        key_id: KeyId,
        key_use: String,
        algorithm: String,
    },
    KeyRotated {
        key_id: KeyId,
        key_use: String,
        algorithm: String,
    },
    KeyDeactivated {
        key_id: KeyId,
        key_use: String,
        algorithm: String,
    },
    IdpCreated {
        idp_id: Uuid,
        protocol: String,
    },
    IdpUpdated {
        idp_id: Uuid,
        protocol: String,
    },
    AuthFlowConfigCreated {
        flow_slug: String,
    },
    AuthFlowConfigUpdated {
        flow_slug: String,
    },
    AuthFlowConfigDeleted {
        flow_slug: String,
    },
    TokenContractUpserted {
        contract_id: String,
    },
    TokenContractDeleted {
        contract_id: String,
    },
    HooksUpdated {
        tenant_id: TenantId,
    },
    GlobalScopeUpserted {
        scope_name: String,
    },
    GlobalScopeDeleted {
        scope_name: String,
    },
    GlobalSettingsUpdated {
        key: String,
        value: Option<String>,
    },
    ConfigImported {
        tenants: usize,
        users: usize,
        clients: usize,
    },
    UserStoreCreated {
        store_id: Uuid,
        slug: String,
        kind: String,
    },
    UserStoreUpdated {
        store_id: Uuid,
        slug: String,
        kind: String,
    },
    UserStoreDeleted {
        slug: String,
    },
    UserStoreTested {
        slug: String,
        success: bool,
    },
    PasswordResetRequested {
        user_id: Option<UserId>,
        store_slug: Option<String>,
    },
    PasswordResetCompleted {
        user_id: UserId,
        store_slug: Option<String>,
    },
    UsernameReminderRequested {
        matched: bool,
    },
    MfaRecoveryCodesGenerated {
        user_id: UserId,
        count: usize,
    },
    MfaRecoveryCodeUsed {
        user_id: UserId,
        remaining: usize,
    },

    // Security
    HookRejected {
        hook_point: String,
        reason_code: String,
    },
    RateLimitExceeded {
        route_group: String,
        principal_hash: String,
    },
    AccountLocked {
        user_id: UserId,
        failed_attempts: u32,
        locked_until: DateTime<Utc>,
    },
    AccountUnlocked {
        user_id: UserId,
        reason: String,
    },
    PasswordBreachDetected {
        user_id: Option<UserId>,
        principal_hash: Option<String>,
        flow: String,
        mode: String,
        breach_count: u64,
    },
    AuthenticatorRenamed {
        user_id: UserId,
        authenticator_id: Uuid,
        method: String,
    },
    AuthenticatorSuspended {
        user_id: UserId,
        authenticator_id: Uuid,
        method: String,
        reason: String,
    },
    AuthenticatorReactivated {
        user_id: UserId,
        authenticator_id: Uuid,
        method: String,
        reason: String,
    },
    AuthenticatorRevoked {
        user_id: UserId,
        authenticator_id: Uuid,
        method: String,
        reason: String,
        sessions_revoked: bool,
    },
    AuthenticatorReenrollmentRequired {
        user_id: UserId,
        reason: String,
    },
    AuthenticatorCounterAnomaly {
        user_id: UserId,
        authenticator_id: Uuid,
        previous_count: i64,
        reported_count: i64,
    },
    EmailChangeInitiated {
        user_id: UserId,
        new_email_hash: String,
    },
    EmailChangeCompleted {
        user_id: UserId,
    },
    EnrollmentInvitationIssued {
        user_id: UserId,
        invitation_id: Uuid,
        channel: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    RecoveryStateEntered {
        user_id: UserId,
        reason: String,
    },
    WebhookCreated {
        webhook_id: Uuid,
    },
    WebhookUpdated {
        webhook_id: Uuid,
    },
    WebhookDeleted {
        webhook_id: Uuid,
    },
    WebhookTested {
        webhook_id: Uuid,
        delivery_id: Uuid,
    },
    WebhookDeliveryRedriven {
        webhook_id: Uuid,
        delivery_id: Uuid,
    },
    OrganizationCreated {
        organization_id: OrganizationId,
        slug: String,
    },
    OrganizationUpdated {
        organization_id: OrganizationId,
        slug: String,
    },
    OrganizationDeleted {
        organization_id: OrganizationId,
        slug: String,
    },
    OrganizationMemberAdded {
        organization_id: OrganizationId,
        user_id: UserId,
    },
    OrganizationMemberUpdated {
        organization_id: OrganizationId,
        user_id: UserId,
    },
    OrganizationMemberRemoved {
        organization_id: OrganizationId,
        user_id: UserId,
    },
    OrganizationIdpBound {
        organization_id: OrganizationId,
        idp_id: Uuid,
        auto_redirect: bool,
    },
    OrganizationIdpUnbound {
        organization_id: OrganizationId,
        idp_id: Uuid,
    },
    OrganizationInvitationCreated {
        organization_id: OrganizationId,
        invitation_id: Uuid,
    },
    OrganizationInvitationAccepted {
        organization_id: OrganizationId,
        invitation_id: Uuid,
        user_id: UserId,
    },
    OrganizationInvitationRevoked {
        organization_id: OrganizationId,
        invitation_id: Uuid,
    },
    OrganizationHrdMatched {
        organization_id: OrganizationId,
        organization_slug: String,
        domain: String,
        auto_redirect: bool,
        idp_slug: Option<String>,
    },
    RoleCreated {
        role_id: Uuid,
        name: String,
        client_id: Option<String>,
    },
    RoleUpdated {
        role_id: Uuid,
        name: String,
    },
    RoleDeleted {
        role_id: Uuid,
        name: String,
    },
    PermissionCreated {
        permission_id: Uuid,
        name: String,
    },
    PermissionDeleted {
        permission_id: Uuid,
        name: String,
    },
    RoleAssignmentChanged {
        /// `user`, `group`, or `client`.
        subject_kind: String,
        subject_id: String,
        role_ids: Vec<Uuid>,
        organization_id: Option<OrganizationId>,
    },
}

impl AuditDetails {
    /// Returns the `AuditEventType` corresponding to this detail variant.
    #[must_use]
    pub const fn event_type(&self) -> AuditEventType {
        match self {
            Self::UserCreated { .. } => AuditEventType::UserCreated,
            Self::UserUpdated { .. } => AuditEventType::UserUpdated,
            Self::UserDeleted { .. } => AuditEventType::UserDeleted,
            Self::UserEmailVerified { .. } => AuditEventType::UserEmailVerified,
            Self::UserEmailVerificationResent { .. } => AuditEventType::UserEmailVerificationResent,
            Self::UserPasswordChanged { .. } => AuditEventType::UserPasswordChanged,
            Self::UserGroupsUpdated { .. } => AuditEventType::UserGroupsUpdated,
            Self::GroupCreated { .. } => AuditEventType::GroupCreated,
            Self::GroupUpdated { .. } => AuditEventType::GroupUpdated,
            Self::GroupDeleted { .. } => AuditEventType::GroupDeleted,
            Self::LoginSuccess { .. } => AuditEventType::LoginSuccess,
            Self::LoginFailure { .. } => AuditEventType::LoginFailure,
            Self::LogoutSuccess { .. } => AuditEventType::LogoutSuccess,
            Self::AuthFlowStarted { .. } => AuditEventType::AuthFlowStarted,
            Self::AuthFlowStepCompleted { .. } => AuditEventType::AuthFlowStepCompleted,
            Self::AuthFlowStepFailed { .. } => AuditEventType::AuthFlowStepFailed,
            Self::AuthFlowCompleted { .. } => AuditEventType::AuthFlowCompleted,
            Self::MfaEnrolled { .. } => AuditEventType::MfaEnrolled,
            Self::MfaChallengeSent { .. } => AuditEventType::MfaChallengeSent,
            Self::MfaChallengeSuccess { .. } => AuditEventType::MfaChallengeSuccess,
            Self::MfaChallengeFailure { .. } => AuditEventType::MfaChallengeFailure,
            Self::SessionCreated { .. } => AuditEventType::SessionCreated,
            Self::SessionExtended { .. } => AuditEventType::SessionExtended,
            Self::SessionRevoked { .. } => AuditEventType::SessionRevoked,
            Self::AuthorizationCodeIssued { .. } => AuditEventType::AuthorizationCodeIssued,
            Self::ParCreated { .. } => AuditEventType::ParCreated,
            Self::DeviceCodeIssued { .. } => AuditEventType::DeviceCodeIssued,
            Self::DeviceCodeAuthorized { .. } => AuditEventType::DeviceCodeAuthorized,
            Self::AccessTokenIssued { .. } => AuditEventType::AccessTokenIssued,
            Self::AccessTokenRefresh { .. } => AuditEventType::AccessTokenRefresh,
            Self::IdTokenIssued { .. } => AuditEventType::IdTokenIssued,
            Self::TokenRevoked { .. } => AuditEventType::TokenRevoked,
            Self::TokenIntrospected { .. } => AuditEventType::TokenIntrospected,
            Self::TokenReplayDetected { .. } => AuditEventType::TokenReplayDetected,
            Self::ClientAuthSuccess { .. } => AuditEventType::ClientAuthSuccess,
            Self::ClientAuthFailure { .. } => AuditEventType::ClientAuthFailure,
            Self::ClientCreated { .. } => AuditEventType::ClientCreated,
            Self::ClientUpdated { .. } => AuditEventType::ClientUpdated,
            Self::ClientSecretRotationWarningSent { .. } => {
                AuditEventType::ClientSecretRotationWarningSent
            }
            Self::ClientSecretRotated { .. } => AuditEventType::ClientSecretRotated,
            Self::FederationInitiated { .. } => AuditEventType::FederationInitiated,
            Self::FederationSuccess { .. } => AuditEventType::FederationSuccess,
            Self::FederationFailure { .. } => AuditEventType::FederationFailure,
            Self::FederationLogoutReceived { .. } => AuditEventType::FederationLogoutReceived,
            Self::FederationAccountLinked { .. } => AuditEventType::FederationAccountLinked,
            Self::FederationAccountUnlinked { .. } => AuditEventType::FederationAccountUnlinked,
            Self::TenantCreated { .. } => AuditEventType::TenantCreated,
            Self::TenantUpdated { .. } => AuditEventType::TenantUpdated,
            Self::KeyGenerated { .. } => AuditEventType::KeyGenerated,
            Self::KeyRotated { .. } => AuditEventType::KeyRotated,
            Self::KeyDeactivated { .. } => AuditEventType::KeyDeactivated,
            Self::IdpCreated { .. } => AuditEventType::IdpCreated,
            Self::IdpUpdated { .. } => AuditEventType::IdpUpdated,
            Self::AuthFlowConfigCreated { .. } => AuditEventType::AuthFlowConfigCreated,
            Self::AuthFlowConfigUpdated { .. } => AuditEventType::AuthFlowConfigUpdated,
            Self::AuthFlowConfigDeleted { .. } => AuditEventType::AuthFlowConfigDeleted,
            Self::TokenContractUpserted { .. } => AuditEventType::TokenContractUpserted,
            Self::TokenContractDeleted { .. } => AuditEventType::TokenContractDeleted,
            Self::HooksUpdated { .. } => AuditEventType::HooksUpdated,
            Self::GlobalScopeUpserted { .. } => AuditEventType::GlobalScopeUpserted,
            Self::GlobalScopeDeleted { .. } => AuditEventType::GlobalScopeDeleted,
            Self::GlobalSettingsUpdated { .. } => AuditEventType::GlobalSettingsUpdated,
            Self::ConfigImported { .. } => AuditEventType::ConfigImported,
            Self::UserStoreCreated { .. } => AuditEventType::UserStoreCreated,
            Self::UserStoreUpdated { .. } => AuditEventType::UserStoreUpdated,
            Self::UserStoreDeleted { .. } => AuditEventType::UserStoreDeleted,
            Self::UserStoreTested { .. } => AuditEventType::UserStoreTested,
            Self::PasswordResetRequested { .. } => AuditEventType::PasswordResetRequested,
            Self::PasswordResetCompleted { .. } => AuditEventType::PasswordResetCompleted,
            Self::UsernameReminderRequested { .. } => AuditEventType::UsernameReminderRequested,
            Self::MfaRecoveryCodesGenerated { .. } => AuditEventType::MfaRecoveryCodesGenerated,
            Self::MfaRecoveryCodeUsed { .. } => AuditEventType::MfaRecoveryCodeUsed,
            Self::HookRejected { .. } => AuditEventType::HookRejected,
            Self::RateLimitExceeded { .. } => AuditEventType::RateLimitExceeded,
            Self::AccountLocked { .. } => AuditEventType::AccountLocked,
            Self::AccountUnlocked { .. } => AuditEventType::AccountUnlocked,
            Self::PasswordBreachDetected { .. } => AuditEventType::PasswordBreachDetected,
            Self::AuthenticatorRenamed { .. } => AuditEventType::AuthenticatorRenamed,
            Self::AuthenticatorSuspended { .. } => AuditEventType::AuthenticatorSuspended,
            Self::AuthenticatorReactivated { .. } => AuditEventType::AuthenticatorReactivated,
            Self::AuthenticatorRevoked { .. } => AuditEventType::AuthenticatorRevoked,
            Self::AuthenticatorReenrollmentRequired { .. } => {
                AuditEventType::AuthenticatorReenrollmentRequired
            }
            Self::AuthenticatorCounterAnomaly { .. } => AuditEventType::AuthenticatorCounterAnomaly,
            Self::EmailChangeInitiated { .. } => AuditEventType::EmailChangeInitiated,
            Self::EmailChangeCompleted { .. } => AuditEventType::EmailChangeCompleted,
            Self::EnrollmentInvitationIssued { .. } => AuditEventType::EnrollmentInvitationIssued,
            Self::RecoveryStateEntered { .. } => AuditEventType::RecoveryStateEntered,
            Self::WebhookCreated { .. } => AuditEventType::WebhookCreated,
            Self::WebhookUpdated { .. } => AuditEventType::WebhookUpdated,
            Self::WebhookDeleted { .. } => AuditEventType::WebhookDeleted,
            Self::WebhookTested { .. } => AuditEventType::WebhookTested,
            Self::WebhookDeliveryRedriven { .. } => AuditEventType::WebhookDeliveryRedriven,
            Self::OrganizationCreated { .. } => AuditEventType::OrganizationCreated,
            Self::OrganizationUpdated { .. } => AuditEventType::OrganizationUpdated,
            Self::OrganizationDeleted { .. } => AuditEventType::OrganizationDeleted,
            Self::OrganizationMemberAdded { .. } => AuditEventType::OrganizationMemberAdded,
            Self::OrganizationMemberUpdated { .. } => AuditEventType::OrganizationMemberUpdated,
            Self::OrganizationMemberRemoved { .. } => AuditEventType::OrganizationMemberRemoved,
            Self::OrganizationIdpBound { .. } => AuditEventType::OrganizationIdpBound,
            Self::OrganizationIdpUnbound { .. } => AuditEventType::OrganizationIdpUnbound,
            Self::OrganizationInvitationCreated { .. } => {
                AuditEventType::OrganizationInvitationCreated
            }
            Self::OrganizationInvitationAccepted { .. } => {
                AuditEventType::OrganizationInvitationAccepted
            }
            Self::OrganizationInvitationRevoked { .. } => {
                AuditEventType::OrganizationInvitationRevoked
            }
            Self::OrganizationHrdMatched { .. } => AuditEventType::OrganizationHrdMatched,
            Self::RoleCreated { .. } => AuditEventType::RoleCreated,
            Self::RoleUpdated { .. } => AuditEventType::RoleUpdated,
            Self::RoleDeleted { .. } => AuditEventType::RoleDeleted,
            Self::PermissionCreated { .. } => AuditEventType::PermissionCreated,
            Self::PermissionDeleted { .. } => AuditEventType::PermissionDeleted,
            Self::RoleAssignmentChanged { .. } => AuditEventType::RoleAssignmentChanged,
        }
    }
}

/// Unstamped audit event draft submitted by application services to `AuditPublisher`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventDraft {
    pub event_type: AuditEventType,
    pub category: AuditCategory,
    pub outcome: AuditOutcome,
    pub tenant: TenantRef,
    pub actor: Option<ActorRef>,
    pub correlation: Option<CorrelationContext>,
    pub details: AuditDetails,
}

impl AuditEventDraft {
    /// Creates a draft deriving `event_type` and `category` from `details`.
    #[must_use]
    pub fn new(
        outcome: AuditOutcome,
        tenant: TenantRef,
        actor: Option<ActorRef>,
        details: AuditDetails,
    ) -> Self {
        let event_type = details.event_type();
        let category = event_type.category();
        Self {
            event_type,
            category,
            outcome,
            tenant,
            actor,
            correlation: None,
            details,
        }
    }

    /// Attaches or overrides correlation context on this draft.
    #[must_use]
    pub fn with_correlation(mut self, correlation: CorrelationContext) -> Self {
        self.correlation = Some(correlation);
        self
    }
}

/// Complete, stamped, immutable audit event envelope ready for transport and SIEM ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub sequence: u64,
    pub timestamp: DateTime<Utc>,
    pub event_type: AuditEventType,
    pub category: AuditCategory,
    pub outcome: AuditOutcome,
    pub tenant: TenantRef,
    pub actor: Option<ActorRef>,
    pub correlation: CorrelationContext,
    pub details: AuditDetails,
}

impl AuditEvent {
    /// Stamps an `AuditEventDraft` with envelope metadata and merged correlation context.
    #[must_use]
    pub fn from_draft(
        draft: AuditEventDraft,
        event_id: Uuid,
        sequence: u64,
        timestamp: DateTime<Utc>,
        fallback_correlation: &CorrelationContext,
    ) -> Self {
        let correlation = match draft.correlation {
            Some(explicit) => explicit.merge_with(fallback_correlation),
            None => fallback_correlation.clone(),
        };
        Self {
            event_id,
            sequence,
            timestamp,
            event_type: draft.event_type,
            category: draft.category,
            outcome: draft.outcome,
            tenant: draft.tenant,
            actor: draft.actor,
            correlation,
            details: draft.details,
        }
    }
}

/// Persisted tamper-evident audit event record stored in PostgreSQL `audit_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAuditEvent {
    pub seq: i64,
    pub id: Uuid,
    pub tenant_id: Option<TenantId>,
    pub occurred_at: DateTime<Utc>,
    pub category: String,
    pub event_type: String,
    pub outcome: String,
    pub actor_type: Option<String>,
    pub actor_id: Option<String>,
    pub target_user_id: Option<UserId>,
    pub method: Option<String>,
    pub authenticator_id: Option<Uuid>,
    pub reason: Option<String>,
    pub ip_hash: Option<String>,
    pub user_agent: Option<String>,
    pub correlation_id: Option<String>,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub event_hash: String,
}

/// Filter parameters for querying tenant-scoped audit events.
#[derive(Debug, Clone, Default)]
pub struct AuditQueryFilter {
    pub target_user_id: Option<UserId>,
    pub category: Option<String>,
    pub event_type: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub before_seq: Option<i64>,
    pub limit: u32,
}

/// Result of verifying a tenant's SHA-256 hash chain in `audit_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub checked_count: u64,
    pub first_invalid_seq: Option<i64>,
    pub first_invalid_id: Option<Uuid>,
    pub detail: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_correlation() -> CorrelationContext {
        CorrelationContext {
            request_id: Some("req-123".into()),
            trace_id: Some("trace-abc".into()),
            flow_id: Some(Uuid::nil()),
            session_id: Some(SessionId::from_uuid(Uuid::nil())),
            client_id: Some(ClientId::parse("spa-app").unwrap()),
        }
    }

    #[test]
    fn all_event_types_roundtrip_json_and_map_to_category() {
        let tenant = TenantRef::new(Some(TenantId::from_uuid(Uuid::nil())), Some("acme".into()));
        let user_id = UserId::from_uuid(Uuid::nil());
        let group_id = GroupId::from_uuid(Uuid::nil());
        let session_id = SessionId::from_uuid(Uuid::nil());
        let client_id = ClientId::parse("web-client").unwrap();
        let key_id = KeyId::parse("key-2026-01").unwrap();
        let tenant_id = TenantId::from_uuid(Uuid::nil());
        let flow_id = Uuid::nil();
        let idp_id = Uuid::nil();
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();

        let all_details = vec![
            AuditDetails::UserCreated {
                user_id,
                source: UserCreationSource::Registration,
                email_verified: false,
            },
            AuditDetails::UserUpdated {
                user_id,
                changed_fields: vec!["tags".into()],
            },
            AuditDetails::UserDeleted { user_id },
            AuditDetails::UserEmailVerified { user_id },
            AuditDetails::UserEmailVerificationResent { user_id },
            AuditDetails::UserPasswordChanged { user_id },
            AuditDetails::UserGroupsUpdated {
                user_id,
                group_ids: vec![group_id],
            },
            AuditDetails::GroupCreated {
                group_id,
                group_name: "admins".into(),
            },
            AuditDetails::GroupUpdated {
                group_id,
                group_name: "admins".into(),
            },
            AuditDetails::GroupDeleted { group_id },
            AuditDetails::LoginSuccess {
                user_id,
                method: LoginMethod::Password,
                mfa_required: true,
            },
            AuditDetails::LoginFailure {
                user_id: None,
                principal_hash: Some("hmac-sha256:deadbeef".into()),
                reason_code: "invalid_credentials".into(),
                method: LoginMethod::Password,
            },
            AuditDetails::LogoutSuccess {
                user_id,
                session_id: Some(session_id),
                scope: LogoutScope::Local,
            },
            AuditDetails::AuthFlowStarted {
                flow_id,
                flow_slug: "default".into(),
                client_id: Some(client_id.clone()),
            },
            AuditDetails::AuthFlowStepCompleted {
                flow_id,
                step_id: "password".into(),
                step_kind: "password".into(),
            },
            AuditDetails::AuthFlowStepFailed {
                flow_id,
                step_id: "password".into(),
                reason_code: "bad_password".into(),
            },
            AuditDetails::AuthFlowCompleted { flow_id, user_id },
            AuditDetails::MfaEnrolled {
                user_id,
                factor: MfaFactor::Totp,
            },
            AuditDetails::MfaChallengeSent {
                user_id,
                factor: MfaFactor::EmailOtp,
            },
            AuditDetails::MfaChallengeSuccess {
                user_id,
                factor: MfaFactor::Passkey,
            },
            AuditDetails::MfaChallengeFailure {
                user_id,
                factor: MfaFactor::Totp,
                reason_code: "invalid_code".into(),
            },
            AuditDetails::SessionCreated {
                session_id,
                user_id,
                ttl_secs: 3600,
            },
            AuditDetails::SessionExtended {
                session_id,
                user_id,
                new_expires_at: now,
            },
            AuditDetails::SessionRevoked {
                session_id,
                user_id,
                revoked_by: SessionRevokedBy::Admin,
            },
            AuditDetails::AuthorizationCodeIssued {
                client_id: client_id.clone(),
                user_id,
                scopes: vec!["openid".into()],
                pkce_used: true,
                dpop_used: false,
            },
            AuditDetails::ParCreated {
                client_id: client_id.clone(),
                scopes: vec!["openid".into()],
            },
            AuditDetails::DeviceCodeIssued {
                client_id: client_id.clone(),
                scopes: vec!["openid".into()],
            },
            AuditDetails::DeviceCodeAuthorized {
                client_id: client_id.clone(),
                user_id,
            },
            AuditDetails::AccessTokenIssued {
                client_id: client_id.clone(),
                user_id: Some(user_id),
                grant_type: "authorization_code".into(),
                scopes: vec!["openid".into()],
                dpop_bound: true,
            },
            AuditDetails::AccessTokenRefresh {
                client_id: client_id.clone(),
                user_id,
                scopes: vec!["openid".into()],
                rotated: true,
            },
            AuditDetails::IdTokenIssued {
                client_id: client_id.clone(),
                user_id,
                encrypted: false,
            },
            AuditDetails::TokenRevoked {
                client_id: client_id.clone(),
                token_type_hint: Some("refresh_token".into()),
            },
            AuditDetails::TokenIntrospected {
                client_id: client_id.clone(),
                active: true,
            },
            AuditDetails::TokenReplayDetected {
                client_id: client_id.clone(),
                user_id,
                token_family_id: Uuid::nil(),
            },
            AuditDetails::ClientAuthSuccess {
                client_id: client_id.clone(),
                auth_method: "private_key_jwt".into(),
            },
            AuditDetails::ClientAuthFailure {
                client_id: Some(client_id.clone()),
                auth_method: "client_secret_basic".into(),
                reason_code: "invalid_secret".into(),
            },
            AuditDetails::ClientCreated {
                client_id: client_id.clone(),
                kind: "confidential".into(),
                source: ClientCreationSource::Admin,
            },
            AuditDetails::ClientUpdated {
                client_id: client_id.clone(),
            },
            AuditDetails::FederationInitiated {
                idp_id,
                protocol: "oidc".into(),
            },
            AuditDetails::FederationSuccess {
                idp_id,
                protocol: "oidc".into(),
                user_id,
                jit_provisioned: true,
            },
            AuditDetails::FederationFailure {
                idp_id,
                protocol: "saml2".into(),
                reason_code: "invalid_signature".into(),
            },
            AuditDetails::FederationLogoutReceived {
                idp_id,
                session_id: Some(session_id),
            },
            AuditDetails::FederationAccountLinked {
                idp_id,
                user_id,
                external_subject: "ext-sub-123".into(),
                link_method: "jit".into(),
            },
            AuditDetails::FederationAccountUnlinked {
                idp_id,
                user_id,
                external_subject: "ext-sub-123".into(),
                unlinked_by: "self_service".into(),
            },
            AuditDetails::TenantCreated {
                tenant_id,
                tenant_slug: "acme".into(),
            },
            AuditDetails::TenantUpdated {
                tenant_id,
                tenant_slug: "acme".into(),
            },
            AuditDetails::KeyGenerated {
                key_id: key_id.clone(),
                key_use: "sig".into(),
                algorithm: "EdDSA".into(),
            },
            AuditDetails::KeyRotated {
                key_id: key_id.clone(),
                key_use: "sig".into(),
                algorithm: "EdDSA".into(),
            },
            AuditDetails::KeyDeactivated {
                key_id,
                key_use: "sig".into(),
                algorithm: "EdDSA".into(),
            },
            AuditDetails::IdpCreated {
                idp_id,
                protocol: "oidc".into(),
            },
            AuditDetails::IdpUpdated {
                idp_id,
                protocol: "oidc".into(),
            },
            AuditDetails::AuthFlowConfigCreated {
                flow_slug: "default".into(),
            },
            AuditDetails::AuthFlowConfigUpdated {
                flow_slug: "default".into(),
            },
            AuditDetails::AuthFlowConfigDeleted {
                flow_slug: "default".into(),
            },
            AuditDetails::TokenContractUpserted {
                contract_id: "tenant:default".into(),
            },
            AuditDetails::TokenContractDeleted {
                contract_id: "tenant:default".into(),
            },
            AuditDetails::HooksUpdated { tenant_id },
            AuditDetails::GlobalScopeUpserted {
                scope_name: "profile".into(),
            },
            AuditDetails::GlobalScopeDeleted {
                scope_name: "profile".into(),
            },
            AuditDetails::GlobalSettingsUpdated {
                key: "server_base_url".into(),
                value: Some("https://auth.example.com".into()),
            },
            AuditDetails::ConfigImported {
                tenants: 1,
                users: 2,
                clients: 3,
            },
            AuditDetails::HookRejected {
                hook_point: "pre_token".into(),
                reason_code: "policy_denied".into(),
            },
            AuditDetails::RateLimitExceeded {
                route_group: "oauth_token".into(),
                principal_hash: "hmac-sha256:cafebabe".into(),
            },
            AuditDetails::AccountLocked {
                user_id,
                failed_attempts: 5,
                locked_until: now,
            },
            AuditDetails::AccountUnlocked {
                user_id,
                reason: "admin_unlock".into(),
            },
            AuditDetails::PasswordBreachDetected {
                user_id: Some(user_id),
                principal_hash: None,
                flow: "registration".into(),
                mode: "block".into(),
                breach_count: 42,
            },
            AuditDetails::WebhookCreated {
                webhook_id: Uuid::nil(),
            },
            AuditDetails::WebhookUpdated {
                webhook_id: Uuid::nil(),
            },
            AuditDetails::WebhookDeleted {
                webhook_id: Uuid::nil(),
            },
            AuditDetails::WebhookTested {
                webhook_id: Uuid::nil(),
                delivery_id: Uuid::nil(),
            },
            AuditDetails::WebhookDeliveryRedriven {
                webhook_id: Uuid::nil(),
                delivery_id: Uuid::nil(),
            },
            AuditDetails::OrganizationCreated {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                slug: "acme".into(),
            },
            AuditDetails::OrganizationUpdated {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                slug: "acme".into(),
            },
            AuditDetails::OrganizationDeleted {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                slug: "acme".into(),
            },
            AuditDetails::OrganizationMemberAdded {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                user_id: UserId::from_uuid(Uuid::nil()),
            },
            AuditDetails::OrganizationMemberUpdated {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                user_id: UserId::from_uuid(Uuid::nil()),
            },
            AuditDetails::OrganizationMemberRemoved {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                user_id: UserId::from_uuid(Uuid::nil()),
            },
            AuditDetails::OrganizationIdpBound {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                idp_id: Uuid::nil(),
                auto_redirect: true,
            },
            AuditDetails::OrganizationIdpUnbound {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                idp_id: Uuid::nil(),
            },
            AuditDetails::OrganizationInvitationCreated {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                invitation_id: Uuid::nil(),
            },
            AuditDetails::OrganizationInvitationAccepted {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                invitation_id: Uuid::nil(),
                user_id: UserId::from_uuid(Uuid::nil()),
            },
            AuditDetails::OrganizationInvitationRevoked {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                invitation_id: Uuid::nil(),
            },
            AuditDetails::OrganizationHrdMatched {
                organization_id: OrganizationId::from_uuid(Uuid::nil()),
                organization_slug: "acme".into(),
                domain: "acme.test".into(),
                auto_redirect: true,
                idp_slug: Some("okta".into()),
            },
            AuditDetails::RoleCreated {
                role_id: Uuid::nil(),
                name: "editor".into(),
                client_id: None,
            },
            AuditDetails::RoleUpdated {
                role_id: Uuid::nil(),
                name: "editor".into(),
            },
            AuditDetails::RoleDeleted {
                role_id: Uuid::nil(),
                name: "editor".into(),
            },
            AuditDetails::PermissionCreated {
                permission_id: Uuid::nil(),
                name: "orders:read".into(),
            },
            AuditDetails::PermissionDeleted {
                permission_id: Uuid::nil(),
                name: "orders:read".into(),
            },
            AuditDetails::RoleAssignmentChanged {
                subject_kind: "user".into(),
                subject_id: Uuid::nil().to_string(),
                role_ids: vec![Uuid::nil()],
                organization_id: None,
            },
        ];

        assert_eq!(all_details.len(), 89);

        for (idx, details) in all_details.into_iter().enumerate() {
            let draft = AuditEventDraft::new(
                AuditOutcome::Success,
                tenant.clone(),
                Some(ActorRef::user(user_id)),
                details,
            );
            let event = AuditEvent::from_draft(
                draft,
                Uuid::now_v7(),
                (idx + 1) as u64,
                now,
                &sample_correlation(),
            );
            let json = serde_json::to_string(&event).unwrap();
            let decoded: AuditEvent = serde_json::from_str(&json).unwrap();
            assert_eq!(event, decoded);
            assert!(json.contains(event.event_type.as_str()));
            assert_eq!(decoded.category, decoded.event_type.category());
        }
    }

    #[test]
    fn login_failure_serialization_contains_no_plaintext_pii_fields() {
        let draft = AuditEventDraft::new(
            AuditOutcome::Failure,
            TenantRef::system(),
            None,
            AuditDetails::LoginFailure {
                user_id: None,
                principal_hash: Some("hmac-sha256:9f86d081884c7d659a2feaa0c55ad015".into()),
                reason_code: "user_not_found".into(),
                method: LoginMethod::Password,
            },
        );
        let event = AuditEvent::from_draft(
            draft,
            Uuid::now_v7(),
            42,
            DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            &sample_correlation(),
        );
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["event_type"], "Login.Failure");
        assert_eq!(value["category"], "authentication");
        assert_eq!(value["outcome"], "failure");
        assert_eq!(value["sequence"], 42);
        assert_eq!(value["correlation"]["request_id"], "req-123");
        let data_obj = value["details"]["data"].as_object().unwrap();
        assert!(!data_obj.contains_key("email"));
        assert!(!data_obj.contains_key("password"));
        assert!(!data_obj.contains_key("ip"));
        assert!(!data_obj.contains_key("ip_address"));
        assert!(data_obj.contains_key("principal_hash"));
    }

    #[test]
    fn correlation_merge_preserves_explicit_fields_and_fills_missing() {
        let fallback = sample_correlation();
        let explicit = CorrelationContext {
            request_id: None,
            trace_id: Some("override-trace".into()),
            flow_id: None,
            session_id: None,
            client_id: None,
        };
        let merged = explicit.merge_with(&fallback);
        assert_eq!(merged.request_id.as_deref(), Some("req-123"));
        assert_eq!(merged.trace_id.as_deref(), Some("override-trace"));
        assert_eq!(merged.flow_id, Some(Uuid::nil()));
    }

    #[test]
    fn audit_event_type_all_roundtrips_parse_and_wildcards() {
        let mut seen = std::collections::HashSet::new();
        for ev in AuditEventType::ALL {
            assert!(
                seen.insert(*ev),
                "duplicate AuditEventType in ALL: {}",
                ev.as_str()
            );
            assert_eq!(AuditEventType::parse_str(ev.as_str()), Some(*ev));
            let json = serde_json::to_string(ev).unwrap();
            let decoded: AuditEventType = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, *ev);
        }
        assert_eq!(AuditEventType::parse_str("DoesNot.Exist"), None);
        let wildcards = AuditEventType::wildcard_prefixes();
        assert!(wildcards.contains(&"User.*".to_owned()));
        assert!(wildcards.contains(&"Webhook.*".to_owned()));
        assert!(wildcards.contains(&"Login.*".to_owned()));
    }
}
