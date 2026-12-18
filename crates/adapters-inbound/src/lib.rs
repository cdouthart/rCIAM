//! Inbound HTTP adapters: Axum handlers, extractors, DTOs, and OpenAPI 3.1.

pub mod correlation;
pub mod dto;
pub mod error;
pub mod extractors;
pub mod handlers;
pub mod qr;
pub mod rate_limit;
pub mod router;
pub mod security;
pub mod templates;

pub use correlation::correlation_middleware;
pub use router::{ApiDoc, build_router, openapi_json_pretty};
pub use templates::TemplateEngine;
