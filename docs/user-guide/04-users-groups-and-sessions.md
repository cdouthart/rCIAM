# 4. Users, Groups, Self-Registration & Active Sessions

## Users

Navigate to **Directory → Users** to view and manage local user accounts in the active tenant. *(Federated logins create transient server-side sessions carrying `upstream_idp_slug`, mapped attributes, and live `upstream_claims` for token contracts and hooks—they do not create local `users` rows.)*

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

### Managing User Groups & Tags
On any user row, click **Groups** or **Tags** to update group memberships or key-value tags:

![Manage User Groups Modal](assets/04-user-groups-tags-modal.png)

---

## Groups

Navigate to **Directory → Groups** to view tenant groups and click **+ New Group** to create a group with a **Group Name** and optional **Description**.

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

Click **Save Registration Policy** (or use the sticky unsaved-changes bar) to apply changes.

---

## Active Sessions

Navigate to **Directory → Active Sessions** to monitor and control live local and transient federated user sessions.

![Active User Sessions](assets/04-active-sessions.png)

- **Session Policy Summary**: Displays the tenant's Max TTL, Inactivity Timeout, active session count, and filtered count (`Showing X of Y sessions`), with a **Configure Session Policy** shortcut to **Security & Token Policy**.
- **Relative Timestamps & Copyable IDs**: Last Activity, Expires At, and Idle Expires show relative times (with exact timestamps on hover), and each truncated session ID includes a **Copy** button.
- **Search & Refresh**: Filter by user email, display name, or session ID, or click **Refresh**.
- **Extend / Revoke**: Choose an extension duration (`+30m`, `+1h`, `+4h`, `+12h`) and click **Extend** on a session row, or click **Revoke** to terminate the session and invalidate its linked refresh tokens.
