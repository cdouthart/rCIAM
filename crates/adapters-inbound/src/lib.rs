//! Inbound HTTP adapters: Axum handlers, extractors, DTOs, and OpenAPI 3.1.

pub mod dto;
pub mod error;
pub mod extractors;
pub mod handlers;
pub mod rate_limit;
pub mod router;
pub mod security;
pub mod templates;

pub use router::build_router;
pub use templates::TemplateEngine;
