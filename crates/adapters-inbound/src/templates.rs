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
        ];

        for (name, default_src) in builtins {
            let src = self
                .load_override(tenant_slug, name)
                .unwrap_or_else(|| default_src.to_owned());
            env.add_template_owned(name.to_owned(), src)
                .map_err(|e| DomainError::Internal(format!("template compile error: {e}")))?;
        }

        let tmpl = env
            .get_template(template_name)
            .map_err(|e| DomainError::Internal(format!("missing template '{template_name}': {e}")))?;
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

