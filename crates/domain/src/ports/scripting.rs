use async_trait::async_trait;

use crate::error::DomainError;
use crate::models::auth_context::{AuthContext, HookStage, ResolvedExternalApi, RestHookEndpoint};

/// Outbound port for executing tenant customization scripts against `AuthContext`.
#[async_trait]
pub trait ScriptEngine: Send + Sync {
    async fn run_hook(
        &self,
        stage: HookStage,
        script: &str,
        ctx: AuthContext,
        apis: &[ResolvedExternalApi],
    ) -> Result<AuthContext, DomainError>;
}

/// Outbound port for invoking declarative external REST webhook endpoints at hook stages.
#[async_trait]
pub trait RestHookClient: Send + Sync {
    async fn run_rest_hook(
        &self,
        stage: HookStage,
        endpoint: &RestHookEndpoint,
        ctx: AuthContext,
        apis: &[ResolvedExternalApi],
    ) -> Result<AuthContext, DomainError>;
}

