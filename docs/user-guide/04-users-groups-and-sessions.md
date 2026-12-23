# 4. Users, Groups, Registration & Sessions

## Users

Navigate to **Identity & Access → Users** to view and manage local and federated users in the active tenant. Use **Search email or name...** to filter the table.

![Users List](assets/04-users-list.png)

### Creating a Local User
Click **+ Create User** to open the **Create Local User** modal:
- **Email**, **Display Name**, **Password** (min 8 characters), and **Tags** (`key=val1,val2` per line).

### Managing User Groups & Tags
On any user row, click **Groups** or **Tags** to update group memberships or key-value tags:

![Manage User Groups Modal](assets/04-user-groups-tags-modal.png)

---

## Groups

Navigate to **Identity & Access → Groups** to view tenant groups and click **+ New Group** to create a group with a **Group Name** and optional **Description**.

Groups can also be used for optional per-client access control on applications that support user-based grants (`authorization_code` or `device_code`). See [Client User & Group Assignments](03-applications-and-clients.md#client-user--group-assignments-optional-access-control) for details.

![Groups List](assets/04-groups-list.png)

---

## User Registration & Password Policy

Navigate to **Identity & Access → User Registration** to configure self-service sign-up (`prompt=create` and `/auth/register`) and password complexity rules.

![User Registration and Password Policy](assets/04-user-registration.png)

### User Self-Registration Policy
- **Toggles**: `Self-Registration Enabled`, `Require Email Verification`, `Require CAPTCHA`, `Honeypot Bot Trap`, `Block Suspicious User-Agents`.
- **Restrictions**: Allowed/Blocked Email Domains, Allowed/Blocked IP CIDRs, Default Groups, Verification Token TTL (CLDR narrow duration like `1d`, `12h`, or raw seconds).
- **Rate Limiting & Bot Protection**: IP Throttle Max Requests & Window, Min Form Submit Time (CLDR narrow durations like `5m`, `2s`, or raw seconds).
- **CAPTCHA Provider**: `Built-in Challenge`, `Cloudflare Turnstile`, `hCaptcha`, or `Google reCAPTCHA` with Site Key and Secret Key.

### Password Complexity Policy
- **Minimum Length** (min 8) and **Maximum Length**.
- **Character Rules**: Require Uppercase, Lowercase, Digit, Special Char, and Disallow Email Substring.
- **Forbidden Passwords**: Comma-separated blocklist.

Click **Save Registration Policy** to apply changes.

---

## Active User Sessions

Navigate to **Identity & Access → User Sessions** to monitor and control live user sessions.

![Active User Sessions](assets/04-active-sessions.png)

- **Session Policy Summary**: Displays the tenant's Max TTL and Inactivity Timeout, with a **Configure Session Policy** shortcut to **Tenant Settings**.
- **Search & Refresh**: Filter by user email, display name, or session ID, or click **Refresh**.
- **Extend / Revoke**: Choose an extension duration (`+30m`, `+1h`, `+4h`, `+12h`) and click **Extend** on a session row, or click **Revoke** to terminate the session and invalidate its linked refresh tokens.
