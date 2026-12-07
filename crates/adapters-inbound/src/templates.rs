use std::path::PathBuf;

use minijinja::{Environment, Value};

use rciam_domain::error::DomainError;

const BASE_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{% block title %}{{ tenant_name }} — Sign In{% endblock %}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f4f6f8; color: #111827; margin: 0; padding: 2rem; }
    .card { max-width: 420px; margin: 2rem auto; background: #fff; border-radius: 10px; padding: 2rem; box-shadow: 0 4px 16px rgba(0,0,0,0.08); }
    h1 { font-size: 1.25rem; margin-top: 0; }
    label { display: block; font-size: 0.875rem; font-weight: 600; margin-top: 1rem; }
    input { width: 100%; box-sizing: border-box; padding: 0.6rem; margin-top: 0.25rem; border: 1px solid #d1d5db; border-radius: 6px; }
    button { width: 100%; margin-top: 1.25rem; padding: 0.7rem; background: #2563eb; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    button.secondary { background: #4b5563; margin-top: 0.75rem; }
    .error { background: #fee2e2; color: #991b1b; padding: 0.6rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.875rem; }
    .ok { background: #dcfce7; color: #166534; padding: 0.6rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.875rem; }
  </style>
</head>
<body>
  <div class="card">
    {% block content %}{% endblock %}
  </div>
</body>
</html>
"#;

const LOGIN_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Sign in to {{ tenant_name }}</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/login/form">
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required autocomplete="username webauthn" />
  <label for="password">Password</label>
  <input id="password" name="password" type="password" required autocomplete="current-password" />
  <button type="submit">Sign In</button>
</form>
<button type="button" class="secondary" onclick="signInWithPasskey()">Sign in with Passkey</button>
{% if self_registration_enabled %}
<p style="text-align:center;margin-top:1rem;font-size:0.875rem;">
  Don't have an account?
  <a href="/t/{{ tenant_slug }}/auth/register?{{ return_to_encoded | default('') }}" style="color:#2563eb;font-weight:600;">Create an account</a>
</p>
{% endif %}
{% if idps %}
<div style="margin-top:1.25rem;border-top:1px solid #e5e7eb;padding-top:1rem;">
  <div style="font-size:0.8rem;color:#6b7280;margin-bottom:0.5rem;">Or continue with</div>
  {% for idp in idps %}
  <a href="/t/{{ tenant_slug }}/federation/{{ idp.protocol }}/{{ idp.slug }}/login?{{ return_to_encoded | default('') }}"
     style="display:block;text-align:center;text-decoration:none;margin-top:0.5rem;padding:0.65rem;border:1px solid #d1d5db;border-radius:6px;color:#111827;font-weight:600;font-size:0.9rem;">
    {{ idp.display_name }}
  </a>
  {% endfor %}
</div>
{% endif %}
<script>
async function signInWithPasskey() {
  const email = document.getElementById('email').value;
  if (!email) { alert('Enter your email first to use a passkey.'); return; }
  const start = await fetch('/t/{{ tenant_slug }}/auth/passkey/start', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ email })
  });
  if (!start.ok) { alert('Passkey login unavailable'); return; }
  const { ceremony_id, options } = await start.json();
  const cred = await navigator.credentials.get(options);
  const fin = await fetch('/t/{{ tenant_slug }}/auth/passkey/finish', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ ceremony_id, response: cred })
  });
  if (fin.ok) { window.location.href = '{{ return_to | default("/t/" ~ tenant_slug ~ "/account/security") }}'; }
  else { alert('Passkey verification failed'); }
}
</script>
{% endblock %}
"#;

const MFA_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Two-Factor Verification</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/mfa/verify">
  <input type="hidden" name="pending_id" value="{{ pending_id }}" />
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="method">Method</label>
  <input id="method" name="method" value="{{ method | default('totp') }}" />
  <label for="code">6-digit Code</label>
  <input id="code" name="code" type="text" inputmode="numeric" required autofocus />
  <button type="submit">Verify</button>
</form>
{% endblock %}
"#;

const ACCOUNT_PASSWORD_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Change Password ({{ tenant_name }})</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
{% if message %}<div class="ok">{{ message }}</div>{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/account/password">
  <label for="current_password">Current Password</label>
  <input id="current_password" name="current_password" type="password" required />
  <label for="new_password">New Password (min 8 chars)</label>
  <input id="new_password" name="new_password" type="password" minlength="8" required />
  <button type="submit">Update Password</button>
</form>
{% endblock %}
"#;

const ACCOUNT_SECURITY_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Account Security ({{ tenant_name }})</h1>
{% if message %}<div class="ok">{{ message }}</div>{% endif %}
{% if otpauth_uri %}
  <p>Scan or import this TOTP URI into your authenticator app:</p>
  <code>{{ otpauth_uri }}</code>
  <form method="post" action="/t/{{ tenant_slug }}/account/mfa/totp/confirm">
    <label for="code">Verification Code</label>
    <input id="code" name="code" type="text" required />
    <button type="submit">Confirm TOTP</button>
  </form>
{% else %}
  <form method="post" action="/t/{{ tenant_slug }}/account/mfa/totp/start">
    <button type="submit">Enroll Authenticator App (TOTP)</button>
  </form>
{% endif %}
<p><a href="/t/{{ tenant_slug }}/account/password">Change Password</a></p>
{% endblock %}
"#;

const DEVICE_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Authorize Device ({{ tenant_name }})</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
{% if message %}<div class="ok">{{ message }}</div>{% endif %}
{% if scopes %}
<p style="font-size:0.9rem;color:#374151;">Requested permissions:</p>
<ul style="font-size:0.875rem;color:#111827;padding-left:1.25rem;">
  {% for sc in scopes %}<li><code>{{ sc }}</code></li>{% endfor %}
</ul>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/oauth/device">
  <label for="user_code">Device Code</label>
  <input id="user_code" name="user_code" type="text" value="{{ user_code | default('') }}" required />
  <button type="submit" name="decision" value="approve">Approve Device</button>
  <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
</form>
{% endblock %}
"#;

const CONSENT_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Authorize {{ client_name }}</h1>
<p style="font-size:0.9rem;color:#374151;">
  <strong>{{ client_name }}</strong> (<code>{{ client_id }}</code>) is requesting access to your
  <strong>{{ tenant_name }}</strong> account with the following scopes:
</p>
<ul style="font-size:0.875rem;color:#111827;padding-left:1.25rem;margin-bottom:1.25rem;">
  {% for sc in scopes %}
  <li><code>{{ sc.name }}</code>{% if sc.description %} — {{ sc.description }}{% endif %}</li>
  {% endfor %}
</ul>
<form method="post" action="/t/{{ tenant_slug }}/oauth/consent">
  <input type="hidden" name="client_id" value="{{ client_id }}" />
  <input type="hidden" name="redirect_uri" value="{{ redirect_uri }}" />
  <input type="hidden" name="scope" value="{{ scope }}" />
  {% if state %}<input type="hidden" name="state" value="{{ state }}" />{% endif %}
  {% if nonce %}<input type="hidden" name="nonce" value="{{ nonce }}" />{% endif %}
  {% if code_challenge %}<input type="hidden" name="code_challenge" value="{{ code_challenge }}" />{% endif %}
  {% if dpop_jkt %}<input type="hidden" name="dpop_jkt" value="{{ dpop_jkt }}" />{% endif %}
  {% if resources_joined %}<input type="hidden" name="resources" value="{{ resources_joined }}" />{% endif %}
  <button type="submit" name="decision" value="approve">Allow</button>
  <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
</form>
{% endblock %}
"#;

const REGISTER_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{{ tenant_name }} — Create Account{% endblock %}
{% block content %}
<h1>Create your {{ tenant_name }} account</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
{% if message %}
<div class="ok">{{ message }}</div>
<p style="font-size:0.875rem;color:#374151;">
  Didn't receive an email?
  <a href="/t/{{ tenant_slug }}/auth/verify-email?{{ return_to_encoded | default('') }}" style="color:#2563eb;">Resend verification email</a>
</p>
<p style="font-size:0.875rem;">
  <a href="/t/{{ tenant_slug }}/auth/login?{{ return_to_encoded | default('') }}" style="color:#2563eb;">Back to Sign In</a>
</p>
{% else %}
<form method="post" action="/t/{{ tenant_slug }}/auth/register/form" id="registerForm">
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <input type="hidden" name="form_token" value="{{ form_token | default('') }}" />
  <div style="position:absolute;left:-9999px;top:-9999px;" aria-hidden="true">
    <label for="website_url">Leave blank</label>
    <input id="website_url" name="website_url" type="text" tabindex="-1" autocomplete="off" />
  </div>

  <label for="email">Email *</label>
  <input id="email" name="email" type="email" required autocomplete="email" oninput="updatePasswordFeedback()" />

  <label for="given_name">First Name (given_name) *</label>
  <input id="given_name" name="given_name" type="text" required autocomplete="given-name" />

  <label for="family_name">Last Name (family_name) *</label>
  <input id="family_name" name="family_name" type="text" required autocomplete="family-name" />

  <label for="name">Full Name (name)</label>
  <input id="name" name="name" type="text" autocomplete="name" placeholder="Optional — defaults to First + Last Name" />

  <label for="preferred_username">Preferred Username</label>
  <input id="preferred_username" name="preferred_username" type="text" autocomplete="username" />

  <details style="margin-top:0.85rem;font-size:0.85rem;">
    <summary style="cursor:pointer;color:#374151;font-weight:600;">Additional OIDC Profile Details (optional)</summary>
    <label for="middle_name">Middle Name</label>
    <input id="middle_name" name="middle_name" type="text" autocomplete="additional-name" />
    <label for="nickname">Nickname</label>
    <input id="nickname" name="nickname" type="text" />
    <label for="locale">Locale (e.g. en-US)</label>
    <input id="locale" name="locale" type="text" />
    <label for="zoneinfo">Time Zone (e.g. America/New_York)</label>
    <input id="zoneinfo" name="zoneinfo" type="text" />
    <label for="birthdate">Birthdate (YYYY-MM-DD)</label>
    <input id="birthdate" name="birthdate" type="date" />
    <label for="gender">Gender</label>
    <input id="gender" name="gender" type="text" />
    <label for="website">Website URL</label>
    <input id="website" name="website" type="url" placeholder="https://..." />
    <label for="picture">Picture URL</label>
    <input id="picture" name="picture" type="url" placeholder="https://..." />
    <label for="profile">Profile URL</label>
    <input id="profile" name="profile" type="url" placeholder="https://..." />
  </details>

  <label for="password">Password *</label>
  <input id="password" name="password" type="password" required autocomplete="new-password" oninput="updatePasswordFeedback()" />

  <div id="pwRules" style="margin-top:0.5rem;padding:0.65rem;background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;font-size:0.8rem;">
    <div style="font-weight:600;margin-bottom:0.35rem;color:#374151;">Password requirements:</div>
    <div id="rule-length" style="color:#6b7280;">• At least {{ password_policy.min_length }} characters (max {{ password_policy.max_length }})</div>
    {% if password_policy.require_uppercase %}<div id="rule-upper" style="color:#6b7280;">• At least one uppercase letter (A-Z)</div>{% endif %}
    {% if password_policy.require_lowercase %}<div id="rule-lower" style="color:#6b7280;">• At least one lowercase letter (a-z)</div>{% endif %}
    {% if password_policy.require_digit %}<div id="rule-digit" style="color:#6b7280;">• At least one digit (0-9)</div>{% endif %}
    {% if password_policy.require_special %}<div id="rule-special" style="color:#6b7280;">• At least one special character</div>{% endif %}
    {% if password_policy.disallow_email_substring %}<div id="rule-email" style="color:#6b7280;">• Must not contain your email address</div>{% endif %}
  </div>

  <label for="password_confirm">Confirm Password *</label>
  <input id="password_confirm" name="password_confirm" type="password" required autocomplete="new-password" oninput="updatePasswordFeedback()" />
  <div id="pwMatchMsg" style="font-size:0.8rem;margin-top:0.25rem;"></div>

  {% if captcha_enabled %}
  <div style="margin-top:1rem;padding:0.75rem;background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;">
    {% if captcha_provider == "builtin" %}
      <input type="hidden" name="captcha_token" value="{{ captcha_token | default('') }}" />
      <label for="captcha_response" style="margin-top:0;">Security Check: {{ captcha_question }}</label>
      <input id="captcha_response" name="captcha_response" type="text" required autocomplete="off" />
    {% elif captcha_provider == "turnstile" %}
      <div class="cf-turnstile" data-sitekey="{{ captcha_site_key }}"></div>
      <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
    {% elif captcha_provider == "hcaptcha" %}
      <div class="h-captcha" data-sitekey="{{ captcha_site_key }}"></div>
      <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
    {% elif captcha_provider == "recaptcha" %}
      <div class="g-recaptcha" data-sitekey="{{ captcha_site_key }}"></div>
      <script src="https://www.google.com/recaptcha/api.js" async defer></script>
    {% endif %}
  </div>
  {% endif %}

  <button type="submit" id="submitBtn">Create Account</button>
</form>
<p style="text-align:center;margin-top:1rem;font-size:0.875rem;">
  Already have an account?
  <a href="/t/{{ tenant_slug }}/auth/login?{{ return_to_encoded | default('') }}" style="color:#2563eb;font-weight:600;">Sign In</a>
</p>
<script>
const PW_POLICY = {
  minLen: {{ password_policy.min_length }},
  maxLen: {{ password_policy.max_length }},
  upper: {% if password_policy.require_uppercase %}true{% else %}false{% endif %},
  lower: {% if password_policy.require_lowercase %}true{% else %}false{% endif %},
  digit: {% if password_policy.require_digit %}true{% else %}false{% endif %},
  special: {% if password_policy.require_special %}true{% else %}false{% endif %},
  noEmail: {% if password_policy.disallow_email_substring %}true{% else %}false{% endif %}
};
function setRuleState(id, ok) {
  const el = document.getElementById(id);
  if (!el) return true;
  const text = el.textContent.replace(/^[✓✗•]\s*/, '');
  el.textContent = (ok ? '✓ ' : '✗ ') + text;
  el.style.color = ok ? '#166534' : '#991b1b';
  return ok;
}
function updatePasswordFeedback() {
  const pw = document.getElementById('password').value || '';
  const confirm = document.getElementById('password_confirm').value || '';
  const email = (document.getElementById('email').value || '').trim().toLowerCase();
  const pwLower = pw.toLowerCase();
  let allOk = true;
  allOk = setRuleState('rule-length', pw.length >= PW_POLICY.minLen && pw.length <= PW_POLICY.maxLen) && allOk;
  if (PW_POLICY.upper) allOk = setRuleState('rule-upper', /[A-Z]/.test(pw)) && allOk;
  if (PW_POLICY.lower) allOk = setRuleState('rule-lower', /[a-z]/.test(pw)) && allOk;
  if (PW_POLICY.digit) allOk = setRuleState('rule-digit', /[0-9]/.test(pw)) && allOk;
  if (PW_POLICY.special) allOk = setRuleState('rule-special', /[^A-Za-z0-9\s]/.test(pw)) && allOk;
  if (PW_POLICY.noEmail) {
    let emailOk = true;
    if (email && pwLower.includes(email)) emailOk = false;
    const local = email.split('@')[0] || '';
    if (local.length >= 3 && pwLower.includes(local)) emailOk = false;
    allOk = setRuleState('rule-email', emailOk && pw.length > 0) && allOk;
  }
  const matchEl = document.getElementById('pwMatchMsg');
  if (confirm.length > 0) {
    const matches = pw === confirm;
    matchEl.textContent = matches ? '✓ Passwords match' : '✗ Passwords do not match';
    matchEl.style.color = matches ? '#166534' : '#991b1b';
    allOk = allOk && matches;
  } else {
    matchEl.textContent = '';
  }
  const btn = document.getElementById('submitBtn');
  if (btn && pw.length > 0) {
    btn.disabled = !allOk;
    btn.style.opacity = allOk ? '1' : '0.6';
  }
}
</script>
{% endif %}
{% endblock %}
"#;

const VERIFY_EMAIL_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{{ tenant_name }} — Verify Email{% endblock %}
{% block content %}
<h1>Email Verification ({{ tenant_name }})</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
{% if message %}
<div class="ok">{{ message }}</div>
<p style="font-size:0.875rem;">
  <a href="/t/{{ tenant_slug }}/auth/login?{{ return_to_encoded | default('') }}" style="color:#2563eb;font-weight:600;">Continue to Sign In</a>
</p>
{% endif %}
{% if show_resend %}
<form method="post" action="/t/{{ tenant_slug }}/auth/verify-email/resend">
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="email">Resend verification email</label>
  <input id="email" name="email" type="email" required placeholder="you@example.com" />
  <button type="submit">Send Verification Link</button>
</form>
{% endif %}
{% endblock %}
"#;

/// Customizable Jinja2-compatible HTML template renderer with per-tenant override support.
#[derive(Clone)]
pub struct TemplateEngine {
    override_dir: Option<PathBuf>,
}

impl Default for TemplateEngine {
    fn default() -> Self {
        Self::new(Some(PathBuf::from("templates")))
    }
}

impl TemplateEngine {
    #[must_use]
    pub fn new(override_dir: Option<PathBuf>) -> Self {
        Self { override_dir }
    }

    pub fn render(
        &self,
        tenant_slug: &str,
        template_name: &str,
        ctx: Value,
    ) -> Result<String, DomainError> {
        let mut env = Environment::new();
        env.set_auto_escape_callback(|name| {
            if name.ends_with(".html") {
                minijinja::AutoEscape::Html
            } else {
                minijinja::AutoEscape::None
            }
        });

        let builtins = [
            ("base.html", BASE_HTML),
            ("login.html", LOGIN_HTML),
            ("mfa.html", MFA_HTML),
            ("account_password.html", ACCOUNT_PASSWORD_HTML),
            ("account_security.html", ACCOUNT_SECURITY_HTML),
            ("device.html", DEVICE_HTML),
            ("consent.html", CONSENT_HTML),
            ("register.html", REGISTER_HTML),
            ("verify_email.html", VERIFY_EMAIL_HTML),
        ];

        for (name, default_src) in builtins {
            let src = self
                .load_override(tenant_slug, name)
                .unwrap_or_else(|| default_src.to_owned());
            env.add_template_owned(name.to_owned(), src)
                .map_err(|e| DomainError::Internal(format!("template compile error: {e}")))?;
        }

        let tmpl = env.get_template(template_name).map_err(|e| {
            DomainError::Internal(format!("missing template '{template_name}': {e}"))
        })?;
        tmpl.render(ctx)
            .map_err(|e| DomainError::Internal(format!("template render error: {e}")))
    }

    fn load_override(&self, tenant_slug: &str, name: &str) -> Option<String> {
        let dir = self.override_dir.as_ref()?;
        let tenant_path = dir.join(tenant_slug).join(name);
        if let Ok(s) = std::fs::read_to_string(tenant_path) {
            return Some(s);
        }
        let default_path = dir.join("default").join(name);
        std::fs::read_to_string(default_path).ok()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use minijinja::context;

    use super::*;

    #[test]
    fn renders_login_template_and_escapes_html() {
        let engine = TemplateEngine::new(None);
        let html = engine
            .render(
                "dev",
                "login.html",
                context! {
                    tenant_slug => "dev",
                    tenant_name => "Dev <script>alert(1)</script>",
                    return_to => "/t/dev/oauth/authorize",
                },
            )
            .unwrap();
        assert!(html.contains("Sign in to Dev &lt;script&gt;alert(1)&lt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
    }
}
