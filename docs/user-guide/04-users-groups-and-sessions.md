# 4. Users, Groups, Self-Registration & Active Sessions

## Users

Navigate to **Directory → Users** to view and manage local user accounts (and JIT-provisioned accounts linked to external user stores) in the active tenant. Users authenticated via an external user store appear with their **Username** and a **User Store** badge. *(By contrast, OIDC/SAML federated logins create transient server-side sessions carrying `upstream_idp_slug`, mapped attributes, and live `upstream_claims` for token contracts and hooks—they do not create `users` rows.)*

### Search, Bulk Selection & Pagination
- Use **Search email or name...** to run server-side filtering across the tenant's local users.
- Use the header **Select all** checkbox or individual row checkboxes to select users; a contextual **bulk-action bar** appears with the selected count, **Apply Tags to Selected**, and **Clear Selection**.
- User IDs are truncated with a one-click **Copy** button; the pagination bar beneath the table displays **`Showing X–Y of Z`** with **Previous** and **Next** controls.

![Users List](assets/04-users-list.png)

### Creating or Editing a Local User
Click **+ Create User** to open the **Create Local User** modal, or open a user's detail view (which keeps **Users** highlighted in the sidebar with a breadcrumb trail) and click **Edit User**:
- **Core Fields**: **Email**, **Display Name**, **Password** (min 8 characters; leave blank when editing to keep the current password, or enter a new value to reset it), **Email Verified**, and **Account Enabled**. Required fields and JSON errors display inline beneath each input.
- **OIDC Profile Claims (optional)**: Collapsed inside an expandable `<details>` section (`given_name`, `family_name`, `nickname`, `preferred_username`, `zoneinfo`, `locale`, etc.) to keep quick user creation focused.
- **Custom Attributes & Tags**: **Custom Attributes (JSON object)** and **Tags** (`key=val1,val2` per line).

### Account Lockout Status & Unlock Action
Users who exceed the tenant's failed password attempt limit are locked atomically across replicas and display a **Locked** badge in **Directory → Users** and in the user detail header (showing the lockout expiry timestamp). Click **Unlock** on the user row or in the user detail view (calls `POST /t/{tenant_slug}/admin/users/{user_id}/unlock`) to immediately reset `failed_login_attempts` and clear `locked_until`.

For B2B multi-organization membership, org-scoped roles, and invitations, see [Organizations & Email-Domain HRD](11-organizations-and-hrd.md).

### Managing User Groups & Tags
On any user row, click **Groups** or **Tags** to update group memberships or key-value tags:

![Manage User Groups Modal](assets/04-user-groups-tags-modal.png)

---

## Groups

Navigate to **Directory → Groups** to view tenant groups and click **+ New Group** to create a group with a **Group Name** and optional **Description**. Group memberships synced from an external user store are source-tracked (`source_store_id`), so manually assigned local memberships are preserved on subsequent logins.

### Editing a Group
On any group row, click **Edit** to open the **Create / Edit Group** modal and rename the group or update its description without affecting existing memberships.

### Managing Group Members (Non-Destructive)
Open a group's detail view (with breadcrumb navigation back to **Groups** and loading skeletons while members fetch) to inspect **Current Members** and manage membership incrementally without replacing unrelated members:
- Use **Filter available users...** in **Add Users to Group**, select one or more users, and click **Add Selected Users**.
- In **Current Members**, remove individual members without altering the rest of the group.

Groups can also be used for optional per-client access control on applications that support user-based grants (`authorization_code` or `device_code`). See [Client User & Group Assignments](03-applications-and-clients.md#client-user--group-assignments-optional-access-control) for details.

![Groups List](assets/04-groups-list.png)

---

## Self-Registration & Password Policy

Navigate to **Directory → Self-Registration** to configure self-service sign-up (`prompt=create` and `/auth/register`) and password complexity rules across two focused cards:

![User Registration and Password Policy](assets/04-user-registration.png)

### Self-Registration & Abuse Protection
When **Self-Registration Enabled** is unchecked, dependent restriction and abuse-protection fields are dimmed and disabled.
- **Toggles**: `Self-Registration Enabled`, `Require Email Verification`, `Require CAPTCHA`, `Honeypot Bot Trap`, `Block Suspicious User-Agents`.
- **Restrictions**: Allowed/Blocked Email Domains, Allowed/Blocked IP CIDRs, Default Groups, Verification Token TTL (CLDR narrow duration like `1d`, `12h`, or raw seconds).
- **Rate Limiting & Bot Protection**: IP Throttle Max Requests & Window, Min Form Submit Time (CLDR narrow durations like `5m`, `2s`, or raw seconds).
- **CAPTCHA Provider**: `Built-in Challenge`, `Cloudflare Turnstile`, `hCaptcha`, or `Google reCAPTCHA`. External **Site Key** and **Secret Key** inputs are hidden when CAPTCHA is disabled or set to `Built-in Challenge`.

### Password Complexity Policy
- **Minimum Length** (min 8) and **Maximum Length**.
- **Character Rules**: Require Uppercase, Lowercase, Digit, Special Char, and Disallow Email Substring.
- **Forbidden Passwords**: Comma-separated blocklist.

### Account Lockout Policy
Persistent per-user lockout applied atomically across replicas after consecutive failed password attempts:
- **Enable Account Lockout** and **Exponential Backoff**.
- **Max Failed Attempts** (default `5`), **Base Lockout (secs)** (default `300`), **Max Lockout (secs)** (default `3600`), and **Failure Reset Window (secs)** (default `900`).

### Breached-Password Screening (HIBP)
Checks new passwords via Have I Been Pwned k-anonymity (5-char SHA-1 prefix only, `Add-Padding: true`) on registration, password change, and password reset:
- **Enable HIBP Screening** and **Fail Open When Unavailable**.
- **Enforcement Mode**: `Block breached passwords` or `Warn (audit only)`.
- **Timeout (ms)** (default `2000`, range `100`–`15000`).

Click **Save Registration Policy** (or use the sticky unsaved-changes bar) to apply changes.

---

## Active Sessions

Navigate to **Directory → Active Sessions** to monitor and control live local and transient federated user sessions.

![Active User Sessions](assets/04-active-sessions.png)

- **Session Policy Summary**: Displays the tenant's Max TTL, Inactivity Timeout, active session count, and filtered count (`Showing X of Y sessions`), with a **Configure Session Policy** shortcut to **Security & Token Policy**.
- **Relative Timestamps & Copyable IDs**: Last Activity, Expires At, and Idle Expires show relative times (with exact timestamps on hover), and each truncated session ID includes a **Copy** button.
- **Search & Refresh**: Filter by user email, display name, or session ID, or click **Refresh**.
- **Extend / Revoke**: Choose an extension duration (`+30m`, `+1h`, `+4h`, `+12h`) and click **Extend** on a session row, or click **Revoke** to terminate the session and invalidate its linked refresh tokens.

---

## Pluggable User Stores (LDAP & External PostgreSQL)

Navigate to **Auth & Security → User Stores** to configure external directories and databases alongside the built-in `local` Postgres user store.

- **Stores Table & Connectivity Test**: Each row shows **Slug**, **Display Name**, **Kind**, **Priority**, **Status**, and actions (**Test**, **Edit**, **Delete**). Enter an optional username or email in **Test identifier (optional)** and click **Test** on any store row to verify binding, lookup, latency, and group resolution.
- **Add / Edit User Store Form**: Configure **Slug**, **Display Name**, **Kind** (`LDAP` or `External PostgreSQL`), **Priority** (lower numbers are tried first), **Enabled**, and **Allow email linking to local users**. Changing **Kind** switches between:
  - **LDAP Settings**: Configure **LDAP URL** (`ldap://` or `ldaps://`), **TLS Mode** (`None`, `StartTLS`, `LDAPS`—scheme must match TLS mode), **Bind DN**, **Bind Password**, **User Search Base**, **User Search Filter** (must contain `{0}`), **Group Attribute** (`memberOf` or `isMemberOf`), **Password Reset Mode** (`Disabled`, `RFC 3062 Extended Op`, `userPassword Modify`, or `Self-Service URL`), and optional **Self-Service Reset URL**.
  - **External PostgreSQL Settings**: Configure **Connection URL**, **Hash Algorithm** (`Auto`, `Argon2`, `Bcrypt`, `Scrypt`, `PBKDF2`), parameterized lookup query (`$1` = login identifier), optional groups query (`$1` = `external_id`), and optional password update query (`$1` = `external_id`, `$2` = `new_password_hash`).
- **Secrets**: Bind passwords and external Postgres connection URLs are write-only, encrypted at rest, and redacted in API responses. When editing an existing store, leave secret fields blank to keep the existing stored credentials.
- **Group Provenance & JIT Provisioning**: Users authenticating against an external store are materialized in rCIAM **only after password verification succeeds**. Store-managed group memberships are synced non-destructively so manually assigned local memberships are preserved.
- **Using in Authentication Flows**: Restrict `Password` or `Identifier` steps with **User Store Slugs** (`user_store_slugs`) or gate downstream MFA stages with `User store slug matches` (`user_store_is`). See [Authentication Flows → Using User Stores in Authentication Flows](06-authentication-flows.md#using-user-stores-in-authentication-flows) and [Pluggable User Stores Guide](../user-stores.md) for full JSON examples.
- **CLI & MCP Parity**: Manage stores with `rciam user-stores list|get|create|update|test|delete` (see [CLI Guide](../cli.md#user-stores-rciam-user-stores)). Read-only inspection and connectivity testing are exposed in `rciam-mcp` as `list_user_stores`, `get_user_store`, and `test_user_store` (see [MCP Guide](../mcp.md)).

---

## Account Recovery

Hosted authentication pages provide enumeration-safe self-service recovery and backup MFA access:

- **Forgot Password** (`/t/{tenant_slug}/auth/password-reset`): Sends a single-use, 30-minute SHA-256-hashed reset link for local and writable external stores, or a configured self-service redirect URL. Completing a reset validates the token before updating the external store (so transient failures do not burn the token), atomically consumes the token after success, and revokes all active sessions and refresh token families for the user.
- **Forgot Username** (`/t/{tenant_slug}/auth/forgot-username`): Sends a reminder email containing the user's login username without disclosing whether the address exists.
- **MFA Recovery Codes** (`/t/{tenant_slug}/auth/account/recovery-codes/regenerate`): Signed-in users can regenerate 10 single-use recovery codes (shown once, hashed at rest with SHA-256) protected by same-origin CSRF checks, and submit a recovery code by selecting **Recovery Code** on the MFA verification prompt.

## Tenant Admin Authenticator Management

From a user's detail view in the Admin Console (metadata-only view), or via the Admin REST API (`/t/{tenant_slug}/admin/users/{user_id}/authenticators*` / `rciam api`) for mutations, tenant administrators can inspect and manage all enrolled authenticators (TOTP devices, synced/device-bound passkeys, roaming security keys, and Email OTP).

- **Metadata-only inspection:** Lists friendly name, type, status (`pending`, `active`, `suspended`, `revoked`), synced/device-bound flags, created timestamp, and last-used timestamp. TOTP seeds, OTP codes, and private key material are never exposed.
- **Actions & Guardrails:**
  - **Rename** — Audited update of the friendly label.
  - **Suspend / Reactivate** — Reason required; revoked authenticators cannot be reactivated.
  - **Revoke / Revoke All** — Reason and confirmation required, with an option to revoke all active sessions and refresh tokens. Revoking a user's last active authenticator moves the account into a **recovery state** rather than downgrading to password-only or email-only access.
  - **Require Re-enrollment** — Requires the user to enroll a new authenticator before their next full session.
  - **Change Email OTP Address** — Requires verifying the new address; notifies the old address; no silent changes.
  - **Issue Enrollment Invitation** — Single-use, short-lived (15 min) invitation sent to a verified channel; never bypasses tenant MFA policy on its own.
  - **Bulk Actions** — Preview (`bulk/preview`) and execute (`bulk/execute`) capped at 100 users with per-user audit records and mandatory user notifications.
- **Security Enforcement:** All mutations are strictly scoped to the admin's tenant (cross-tenant IDs return `404`), require granular permissions and recent **phishing-resistant** step-up authentication (`amr` containing `fido`/`hwk`), block self-weakening, and prevent managing equal- or higher-privilege accounts without `authenticators:manage_privileged`. User security notifications cannot be suppressed.

For incident response, metrics, and staged rollout guidance, see [Authenticator Operations Runbook](../authenticator-runbook.md).
