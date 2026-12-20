# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Rust with Axum for the server and Backend-for-Frontend; a vanilla HTML, CSS, and JavaScript management console; PostgreSQL and Valkey.

## Users

Primary users are tenant administrators managing identity and access settings.

## Product Purpose

rCIAM provides OAuth 2.0 and OpenID Connect identity and access management for multi-tenant environments, including a browser-based management console for administration and configuration.

## Positioning

rCIAM is an open-source, Rust-based CIAM platform that combines tenant isolation, federation, authentication flows, token customization, and operations-oriented administration.

## Operating Context

Administrators work in a management console to manage tenants, OAuth applications and clients, users, groups, sessions, signing keys, identity providers, authentication flows, branding, token policies, scopes, resources, contracts, and lifecycle hooks. The console uses an OIDC-secured Backend-for-Frontend with server-side bearer tokens.

## Capabilities and Constraints

- Supports OAuth 2.0 and OpenID Connect for separate tenant issuers.
- Runs as a Cargo workspace with domain, application, inbound adapter, outbound adapter, server, and BFF components.
- Uses PostgreSQL for persistence and Valkey or logging transports for operational event flows.
- Existing console assets are in `ui/index.html`, `ui/styles.css`, and `ui/app.js`.
- The project is experimental and has not received independent security certification or the operational validation required for a production identity provider.

## Brand Commitments

The existing browser console is branded rCIAM with a simple "r" badge and the Global Admin Console / rCIAM Admin names.

## Evidence on Hand

- Project overview and development workflow: `README.md`
- Admin workflow documentation: `docs/user-guide/`
- Existing management console: `ui/index.html`
- Existing console behavior: `ui/app.js`
- Existing console styling: `ui/styles.css`

## Product Principles

- Keep tenant and identity configuration isolated and explicit.
- Protect administrative operations with OIDC and least-privilege scopes.
- Favor operational clarity, auditability, and predictable configuration.
- Preserve existing product behavior while improving usability and visual craftsmanship.
- Treat sensitive identity data and security-sensitive controls with care.

## Accessibility & Inclusion

No additional accessibility requirements have been confirmed beyond preserving usable keyboard and screen-reader behavior while improving the existing console.
