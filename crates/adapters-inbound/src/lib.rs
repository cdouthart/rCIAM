//! Inbound HTTP adapters: Axum handlers, extractors, DTOs, and OpenAPI 3.1.

pub mod correlation;
pub mod dto;
pub mod error;
pub mod extractors;
pub mod handlers;
pub mod metrics;
pub mod qr;
pub mod rate_limit;
pub mod router;
pub mod security;
pub mod templates;

pub use correlation::correlation_middleware;
pub use rate_limit::{TrustedClientIp, TrustedProxies, extract_trusted_client_ip};
pub use router::{
    ApiDoc, RouterOptions, build_router, build_router_with_options, openapi_json_pretty,
};
pub use templates::TemplateEngine;
