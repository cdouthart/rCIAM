# B2B Organizations & Email-Domain Home-Realm Discovery (HRD)

rCIAM supports multi-organization B2B tenancy within a single tenant (`migrations/0016_organizations.sql`), combining explicit OAuth `organization` scoping, per-organization branding, org-scoped roles, upstream IdP bindings, verified-email invitations, and identifier-first Email-Domain HRD.

## Data Model

- **`organizations`**: Tenant-scoped (`UNIQUE (tenant_id, slug)`), `verified_domains` array (GIN-indexed, uniqueness enforced tenant-wide via transaction-scoped PostgreSQL advisory lock `org_domains:{tenant_id}`), optional partial `branding_override`, arbitrary `metadata` JSON, and `enabled`.
- **`organization_members`**: Maps `(organization_id, user_id)` with `roles TEXT[]` (normalized, deduplicated).
- **`organization_idps`**: Binds tenant upstream IdPs to an organization with `auto_redirect` (at most one `auto_redirect: true` binding per organization).
- **`organization_invitations`**: Stores SHA-256 hash of `orginv_...` single-use invitation tokens, `email`, `roles`, `expires_at`, `accepted_at`, and `revoked_at`. Raw tokens are returned once on creation and redacted on list.
- **`clients.organization_mode`**: `disabled` (default), `optional`, or `required`.
- **Token/Flow linkage**: Nullable `organization_id` FK persisted on `auth_flow_sessions`, `authorization_codes`, `refresh_tokens`, and `pushed_authorization_requests`.

## OAuth 2.0 `organization` Parameter & PAR Enforcement

| Client `organization_mode` | Missing `organization` | Valid `organization` | Disabled / Unknown `organization` |
| :--- | :--- | :--- | :--- |
| `disabled` | Allowed (no org context) | `400 invalid_request` | `400 invalid_request` |
| `optional` | Allowed (no org context; HRD may still resolve) | Enforces membership/IdP access | `400 invalid_request` / `access_denied` |
| `required` | `400 invalid_request` on `/oauth/authorize` and `/oauth/par` | Enforces membership/IdP access | `400 invalid_request` / `access_denied` |

- `organization` accepts an organization slug or UUID.
- PAR (`POST /oauth/par`) enforces `organization_mode` unconditionally so clients cannot bypass `required` or `disabled` policies by pushing a request object.
- Authorization checks pass if the user is either an explicit local member (`organization_members`) OR signed in via a federated IdP bound to the organization (`organization_idps`).

## Email-Domain Home-Realm Discovery (HRD)

- Built-in flow slug: **`identifier-first-hrd`** (uses an `Identifier (Email First)` step with `enable_email_domain_hrd: true`, the default).
- When a user submits their email on the identifier step, `OrganizationService::resolve_hrd_for_email` extracts the domain and matches an enabled organization's `verified_domains`.
- If matched:
  1. `flow_session.organization_id` is recorded and `Organization.HrdMatched` is audited.
  2. The login `return_to` URL is updated to preserve `?organization=<slug>` across redirects/consent, and `login_identifier` is prefilled on the login template.
  3. If the organization has a single enabled bound IdP with `auto_redirect: true`, rCIAM automatically initiates the upstream OIDC/SAML redirect.
  4. Otherwise, hosted login filters external IdP buttons to the organization's bound IdPs and applies any `branding_override`.
- Flow conditions: `has_organization` and `organization_is { slug }` can gate downstream MFA or step-up stages.

## Token Contracts, CEL & Refresh-Token Re-Verification

When issuing tokens for an authorization code or rotating a refresh token:
- `OrganizationService::build_org_context_for_grant` re-verifies that the organization is still enabled and the session's user/federated IdP remains authorized.
- If the org was disabled or the member was removed, **refresh token rotation fails immediately**.
- `AuthContext.org` exposes:
  - `org.id`, `org.slug`, `org.display_name`, `org.roles`, `org.metadata`
  - Top-level CEL aliases: `org_id`, `org_slug`, `org_roles`

## Invitation Security Model

- Tokens are generated with high entropy, prefixed with `orginv_`, and stored strictly as SHA-256 hashes.
- Acceptance (`GET`/`POST /t/{tenant_slug}/auth/invitations/accept`) requires an authenticated session whose **verified email** matches the invitation email case-insensitively.
- `mark_invitation_accepted` executes atomically so concurrent replays cannot accept the same invitation twice.
- Expired or revoked invitations older than 30 days are purged by the background cleanup worker.

## Admin & Auth REST API Endpoints

All admin routes require `Authorized<TenantAdmin>` (also available without `/t/{tenant_slug}` prefix on subdomain hosts):

| Method & Path | Purpose |
| :--- | :--- |
| `GET /t/{tenant_slug}/admin/organizations?q=...` | List organizations |
| `POST /t/{tenant_slug}/admin/organizations` | Create organization |
| `GET /t/{tenant_slug}/admin/organizations/{org_id}` | Get organization by UUID or slug (includes disabled orgs) |
| `PUT /t/{tenant_slug}/admin/organizations/{org_id}` | Update organization |
| `DELETE /t/{tenant_slug}/admin/organizations/{org_id}` | Delete organization (cascades) |
| `GET /t/{tenant_slug}/admin/organizations/{org_id}/members?q=&limit=&offset=` | List members (paginated) |
| `POST /t/{tenant_slug}/admin/organizations/{org_id}/members` | Add/upsert member roles |
| `PUT /t/{tenant_slug}/admin/organizations/{org_id}/members/{user_id}` | Update member roles |
| `DELETE /t/{tenant_slug}/admin/organizations/{org_id}/members/{user_id}` | Remove member |
| `GET /t/{tenant_slug}/admin/organizations/{org_id}/idps` | List bound IdPs |
| `POST /t/{tenant_slug}/admin/organizations/{org_id}/idps` | Bind IdP (`idp_id`, `auto_redirect`) |
| `DELETE /t/{tenant_slug}/admin/organizations/{org_id}/idps/{idp_id}` | Unbind IdP |
| `GET /t/{tenant_slug}/admin/organizations/{org_id}/invitations` | List invitations (tokens redacted) |
| `POST /t/{tenant_slug}/admin/organizations/{org_id}/invitations` | Create invitation (returns one-time `token` & `accept_url`) |
| `DELETE /t/{tenant_slug}/admin/organizations/{org_id}/invitations/{invitation_id}` | Revoke invitation |
| `GET/POST /t/{tenant_slug}/auth/invitations/accept` | Hosted HTML / JSON invitation acceptance |

## Audit Events

12 event types are emitted under the `Organization` category: `Organization.Created`, `Organization.Updated`, `Organization.Deleted`, `Organization.MemberAdded`, `Organization.MemberUpdated`, `Organization.MemberRemoved`, `Organization.IdpBound`, `Organization.IdpUnbound`, `Organization.InvitationCreated`, `Organization.InvitationAccepted`, `Organization.InvitationRevoked`, and `Organization.HrdMatched`.

## Downstream Parity

- **Admin Console**: **Directory → Organizations** (`ui/js/views/organizations.js`, `tests/ui/organizations.test.mjs`).
- **MCP Server**: 5 always-enabled read tools, 6 `--allow-writes` tools, and 3 documented safety exclusions (`docs/mcp.md`).
- **CLI**: `rciam org` / `rciam organization` subcommands (`docs/cli.md`).
- **E2E Functional Tests**: `tests/functional/suites/13-organizations-hrd.test.mjs`.
