use std::path::PathBuf;

use minijinja::context;
use minijinja::value::Serde;
use minijinja::{Environment, Value};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::{Tenant, TenantBranding};

const LOGOUT_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{% set b = branding | default({}) %}{{ b.display_name | default(tenant_name) }} — Sign Out{% endblock %}
{% block content %}
  {% if frontchannel_logout_urls and frontchannel_logout_urls | length > 0 %}
  <div class="header">
    <h1>Signing you out&hellip;</h1>
    <p class="subtitle">Completing sign-out with connected applications.</p>
  </div>
  {% for fc_url in frontchannel_logout_urls %}
  <iframe src="{{ fc_url }}" style="display:none;width:0;height:0;border:0" aria-hidden="true"></iframe>
  {% endfor %}
  {% if redirect_target %}
  <div class="footer" style="margin-top:16px">
    <a href="{{ redirect_target }}" class="btn btn-primary">Continue</a>
  </div>
  <script>
    (function () {
      var target = {{ redirect_target_json | safe }};
      var frames = document.querySelectorAll("iframe");
      var remaining = frames.length;
      var redirected = false;
      function go() {
        if (!redirected) {
          redirected = true;
          window.location.replace(target);
        }
      }
      frames.forEach(function (f) {
        f.addEventListener("load", function () {
          remaining -= 1;
          if (remaining <= 0) { go(); }
        });
      });
      setTimeout(go, 2000);
    })();
  </script>
  {% else %}
  <div class="footer" style="margin-top:16px">
    <p class="subtitle">You have been signed out.</p>
    <a href="/t/{{ tenant_slug }}/auth/login" class="btn btn-primary">Sign in again</a>
  </div>
  {% endif %}
  {% else %}
  <div class="header">
    <h1>Signed out</h1>
    {% set b = branding | default({}) %}<p class="subtitle">Your session for {{ b.display_name | default(tenant_name) }} has ended.</p>
  </div>
  <div class="footer" style="margin-top:16px">
    <a href="/t/{{ tenant_slug }}/auth/login" class="btn btn-primary">Sign in again</a>
  </div>
  {% endif %}
{% endblock %}"#;

const BASE_HTML: &str = r#"<!DOCTYPE html>
{%- set b = branding | default({}) -%}
{%- set brand_name = b.display_name | default(tenant_name) -%}
{%- set preset = b.preset | default('modern') -%}
{%- set color_mode = b.color_mode | default('auto') -%}
{%- set layout = b.layout | default('centered') -%}
{%- set radius_scale = b.border_radius | default('rounded') -%}
{%- set font_family = b.font_family | default('system') -%}
<html lang="en" data-preset="{{ preset }}" data-mode="{{ color_mode }}" data-layout="{{ layout }}" data-radius="{{ radius_scale }}" data-font="{{ font_family }}" style="{% if b.primary_color %}--rciam-primary:{{ b.primary_color }};--rciam-primary-hover:{{ b.primary_color }};{% endif %}{% if b.accent_color %}--rciam-accent:{{ b.accent_color }};{% endif %}{% if b.background_color %}--rciam-bg:{{ b.background_color }};{% endif %}{% if b.surface_color %}--rciam-surface:{{ b.surface_color }};{% endif %}{% if b.text_color %}--rciam-text:{{ b.text_color }};{% endif %}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{% block title %}{{ brand_name }} — Sign In{% endblock %}</title>
  {% if b.favicon_url %}<link rel="icon" href="{{ b.favicon_url }}" />{% endif %}
  <style>
    :root {
      --rciam-primary: #2563eb;
      --rciam-primary-hover: #1d4ed8;
      --rciam-accent: #4f46e5;
      --rciam-bg: #f1f5f9;
      --rciam-surface: #ffffff;
      --rciam-surface-subtle: #f8fafc;
      --rciam-text: #0f172a;
      --rciam-muted: #64748b;
      --rciam-border: #e2e8f0;
      --rciam-input-bg: #ffffff;
      --rciam-input-border: #cbd5e1;
      --rciam-radius: 12px;
      --rciam-input-radius: 8px;
      --rciam-btn-radius: 8px;
      --rciam-font: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --rciam-shadow: 0 10px 25px -5px rgba(15, 23, 42, 0.08), 0 4px 10px -6px rgba(15, 23, 42, 0.04);
      --rciam-error-bg: #fef2f2;
      --rciam-error-text: #991b1b;
      --rciam-error-border: #fecaca;
      --rciam-ok-bg: #f0fdf4;
      --rciam-ok-text: #166534;
      --rciam-ok-border: #bbf7d0;
      --rciam-info-bg: #eff6ff;
      --rciam-info-text: #1e40af;
      --rciam-info-border: #bfdbfe;
    }

    html[data-preset="minimal"] {
      --rciam-primary: #18181b;
      --rciam-primary-hover: #27272a;
      --rciam-accent: #52525b;
      --rciam-bg: #ffffff;
      --rciam-surface: #ffffff;
      --rciam-surface-subtle: #fafafa;
      --rciam-text: #18181b;
      --rciam-muted: #71717a;
      --rciam-border: #e4e4e7;
      --rciam-input-border: #d4d4d8;
      --rciam-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    }

    html[data-preset="corporate"] {
      --rciam-primary: #1e40af;
      --rciam-primary-hover: #1e3a8a;
      --rciam-accent: #0f766e;
      --rciam-bg: #f8fafc;
      --rciam-surface: #ffffff;
      --rciam-surface-subtle: #f1f5f9;
      --rciam-text: #0f172a;
      --rciam-muted: #475569;
      --rciam-border: #cbd5e1;
      --rciam-input-border: #94a3b8;
      --rciam-shadow: 0 4px 12px rgba(15, 23, 42, 0.06);
    }

    html[data-radius="sharp"] {
      --rciam-radius: 4px;
      --rciam-input-radius: 3px;
      --rciam-btn-radius: 3px;
    }

    html[data-radius="pill"] {
      --rciam-radius: 20px;
      --rciam-input-radius: 9999px;
      --rciam-btn-radius: 9999px;
    }

    html[data-font="sans"] {
      --rciam-font: "Inter", "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    }

    html[data-font="serif"] {
      --rciam-font: Georgia, Cambria, "Times New Roman", Times, serif;
    }

    html[data-font="mono"] {
      --rciam-font: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    html[data-mode="dark"] {
      --rciam-bg: #0b1120;
      --rciam-surface: #111827;
      --rciam-surface-subtle: #1e293b;
      --rciam-text: #f8fafc;
      --rciam-muted: #94a3b8;
      --rciam-border: #1e293b;
      --rciam-input-bg: #0f172a;
      --rciam-input-border: #334155;
      --rciam-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
      --rciam-error-bg: rgba(127, 29, 29, 0.35);
      --rciam-error-text: #fecaca;
      --rciam-error-border: rgba(248, 113, 113, 0.35);
      --rciam-ok-bg: rgba(20, 83, 45, 0.35);
      --rciam-ok-text: #bbf7d0;
      --rciam-ok-border: rgba(74, 222, 128, 0.35);
      --rciam-info-bg: rgba(30, 58, 138, 0.35);
      --rciam-info-text: #bfdbfe;
      --rciam-info-border: rgba(96, 165, 250, 0.35);
    }

    @media (prefers-color-scheme: dark) {
      html[data-mode="auto"] {
        --rciam-bg: #0b1120;
        --rciam-surface: #111827;
        --rciam-surface-subtle: #1e293b;
        --rciam-text: #f8fafc;
        --rciam-muted: #94a3b8;
        --rciam-border: #1e293b;
        --rciam-input-bg: #0f172a;
        --rciam-input-border: #334155;
        --rciam-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
        --rciam-error-bg: rgba(127, 29, 29, 0.35);
        --rciam-error-text: #fecaca;
        --rciam-error-border: rgba(248, 113, 113, 0.35);
        --rciam-ok-bg: rgba(20, 83, 45, 0.35);
        --rciam-ok-text: #bbf7d0;
        --rciam-ok-border: rgba(74, 222, 128, 0.35);
        --rciam-info-bg: rgba(30, 58, 138, 0.35);
        --rciam-info-text: #bfdbfe;
        --rciam-info-border: rgba(96, 165, 250, 0.35);
      }
    }

    *, *::before, *::after { box-sizing: border-box; }

    body {
      font-family: var(--rciam-font);
      background: var(--rciam-bg);
      color: var(--rciam-text);
      margin: 0;
      min-height: 100vh;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    .rciam-shell {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 2rem 1rem;
    }

    .rciam-brand-panel {
      display: none;
    }

    .rciam-main-panel {
      width: 100%;
      max-width: 440px;
      display: flex;
      flex-direction: column;
      align-items: center;
    }

    .rciam-brand-header {
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      margin-bottom: 1.25rem;
    }

    .rciam-logo-img {
      max-height: 44px;
      max-width: 180px;
      object-fit: contain;
      margin-bottom: 0.65rem;
    }

    .rciam-monogram {
      width: 48px;
      height: 48px;
      border-radius: 12px;
      background: linear-gradient(135deg, var(--rciam-primary), var(--rciam-accent));
      color: #ffffff;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      font-size: 1.25rem;
      letter-spacing: -0.02em;
      margin-bottom: 0.65rem;
      box-shadow: 0 4px 12px rgba(37, 99, 235, 0.25);
    }

    .rciam-brand-name {
      font-size: 1.05rem;
      font-weight: 700;
      color: var(--rciam-text);
    }

    .rciam-brand-tagline {
      font-size: 0.85rem;
      color: var(--rciam-muted);
      margin-top: 0.2rem;
    }

    .card {
      width: 100%;
      background: var(--rciam-surface);
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-radius);
      padding: 2rem;
      box-shadow: var(--rciam-shadow);
    }

    html[data-layout="split_screen"] .rciam-shell {
      padding: 0;
      flex-direction: row;
      align-items: stretch;
      justify-content: stretch;
    }

    html[data-layout="split_screen"] .rciam-brand-panel {
      display: flex;
      flex-direction: column;
      justify-content: center;
      padding: 3rem;
      width: 44%;
      background: linear-gradient(145deg, var(--rciam-primary), var(--rciam-accent));
      color: #ffffff;
      position: relative;
      overflow: hidden;
    }

    html[data-layout="split_screen"] .rciam-brand-panel::after {
      content: "";
      position: absolute;
      inset: 0;
      background: radial-gradient(circle at 20% 20%, rgba(255,255,255,0.14), transparent 55%),
                  radial-gradient(circle at 80% 80%, rgba(0,0,0,0.18), transparent 55%);
      pointer-events: none;
    }

    html[data-layout="split_screen"] .rciam-brand-panel-inner {
      position: relative;
      z-index: 1;
      max-width: 380px;
      margin: 0 auto;
    }

    html[data-layout="split_screen"] .rciam-brand-panel .rciam-monogram {
      background: rgba(255, 255, 255, 0.18);
      backdrop-filter: blur(8px);
      border: 1px solid rgba(255, 255, 255, 0.28);
      width: 56px;
      height: 56px;
      font-size: 1.4rem;
    }

    html[data-layout="split_screen"] .rciam-brand-panel .rciam-brand-name {
      color: #ffffff;
      font-size: 1.75rem;
      line-height: 1.2;
    }

    html[data-layout="split_screen"] .rciam-brand-panel .rciam-brand-tagline {
      color: rgba(255, 255, 255, 0.88);
      font-size: 1rem;
      margin-top: 0.6rem;
    }

    html[data-layout="split_screen"] .rciam-main-panel {
      width: 56%;
      max-width: none;
      justify-content: center;
      padding: 2.5rem 1.5rem;
    }

    html[data-layout="split_screen"] .rciam-main-panel .card {
      max-width: 440px;
    }

    html[data-layout="split_screen"] .rciam-main-panel .rciam-brand-header {
      display: none;
    }

    @media (max-width: 860px) {
      html[data-layout="split_screen"] .rciam-shell {
        flex-direction: column;
        padding: 1.5rem 1rem;
        justify-content: center;
      }
      html[data-layout="split_screen"] .rciam-brand-panel {
        display: none;
      }
      html[data-layout="split_screen"] .rciam-main-panel {
        width: 100%;
        padding: 0;
      }
      html[data-layout="split_screen"] .rciam-main-panel .rciam-brand-header {
        display: flex;
      }
    }

    h1 {
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.015em;
      margin: 0 0 0.35rem 0;
      color: var(--rciam-text);
    }

    .rciam-subtitle {
      font-size: 0.9rem;
      color: var(--rciam-muted);
      margin: 0 0 1.25rem 0;
    }

    label {
      display: block;
      font-size: 0.85rem;
      font-weight: 600;
      margin-top: 1rem;
      color: var(--rciam-text);
    }

    input, select {
      width: 100%;
      padding: 0.65rem 0.8rem;
      margin-top: 0.35rem;
      background: var(--rciam-input-bg);
      color: var(--rciam-text);
      border: 1px solid var(--rciam-input-border);
      border-radius: var(--rciam-input-radius);
      font-family: inherit;
      font-size: 0.95rem;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }

    input:focus, select:focus, button:focus-visible, a:focus-visible, summary:focus-visible {
      outline: none;
      border-color: var(--rciam-primary);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--rciam-primary) 22%, transparent);
    }

    .rciam-pw-wrap {
      position: relative;
      display: flex;
      align-items: center;
      margin-top: 0.35rem;
    }

    .rciam-pw-wrap input {
      margin-top: 0;
      padding-right: 2.75rem;
    }

    .rciam-pw-toggle {
      position: absolute;
      right: 0.45rem;
      top: 50%;
      transform: translateY(-50%);
      width: auto;
      margin: 0;
      padding: 0.3rem;
      background: transparent;
      color: var(--rciam-muted);
      border: 0;
      border-radius: 6px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
    }

    .rciam-pw-toggle:hover {
      color: var(--rciam-text);
      background: var(--rciam-surface-subtle);
    }

    button {
      width: 100%;
      margin-top: 1.25rem;
      padding: 0.72rem 1rem;
      background: var(--rciam-primary);
      color: #ffffff;
      border: 1px solid transparent;
      border-radius: var(--rciam-btn-radius);
      font-family: inherit;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      transition: background-color 0.15s ease, opacity 0.15s ease, transform 0.05s ease;
    }

    button:hover:not(:disabled) {
      background: var(--rciam-primary-hover);
    }

    button:active:not(:disabled) {
      transform: translateY(1px);
    }

    button:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    button.secondary {
      background: var(--rciam-surface-subtle);
      color: var(--rciam-text);
      border: 1px solid var(--rciam-border);
      margin-top: 0.75rem;
    }

    button.secondary:hover:not(:disabled) {
      background: var(--rciam-border);
    }

    button.btn-inline {
      width: auto;
      margin-top: 0;
      padding: 0.38rem 0.7rem;
      font-size: 0.8rem;
      white-space: nowrap;
    }

    .rciam-btn-row {
      display: flex;
      gap: 0.75rem;
      margin-top: 1.25rem;
    }

    .rciam-btn-row button {
      margin-top: 0;
      flex: 1;
    }

    .alert, .error, .ok, .info {
      display: flex;
      align-items: flex-start;
      gap: 0.6rem;
      padding: 0.75rem 0.9rem;
      border-radius: var(--rciam-input-radius);
      margin-bottom: 1rem;
      font-size: 0.875rem;
      border: 1px solid transparent;
    }

    .error {
      background: var(--rciam-error-bg);
      color: var(--rciam-error-text);
      border-color: var(--rciam-error-border);
    }

    .ok {
      background: var(--rciam-ok-bg);
      color: var(--rciam-ok-text);
      border-color: var(--rciam-ok-border);
    }

    .info {
      background: var(--rciam-info-bg);
      color: var(--rciam-info-text);
      border-color: var(--rciam-info-border);
    }

    .rciam-alert-icon {
      flex-shrink: 0;
      width: 18px;
      height: 18px;
      margin-top: 1px;
    }

    .rciam-divider {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      margin: 1.25rem 0 0.85rem;
      color: var(--rciam-muted);
      font-size: 0.8rem;
    }

    .rciam-divider::before, .rciam-divider::after {
      content: "";
      flex: 1;
      height: 1px;
      background: var(--rciam-border);
    }

    .rciam-idp-btn {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 0.5rem;
      text-decoration: none;
      margin-top: 0.5rem;
      padding: 0.65rem 0.9rem;
      background: var(--rciam-surface);
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-btn-radius);
      color: var(--rciam-text);
      font-weight: 600;
      font-size: 0.9rem;
      transition: background-color 0.15s ease, border-color 0.15s ease;
    }

    .rciam-idp-btn:hover {
      background: var(--rciam-surface-subtle);
      border-color: var(--rciam-input-border);
    }

    .rciam-link {
      color: var(--rciam-primary);
      font-weight: 600;
      text-decoration: none;
    }

    .rciam-link:hover {
      text-decoration: underline;
    }

    .rciam-subnav {
      display: flex;
      gap: 0.4rem;
      margin: 0 0 1.15rem;
      padding: 0.25rem;
      background: var(--rciam-surface-subtle);
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-input-radius);
    }

    .rciam-subnav a {
      flex: 1;
      text-align: center;
      padding: 0.45rem 0.75rem;
      border-radius: calc(var(--rciam-input-radius) - 2px);
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--rciam-muted);
      text-decoration: none;
      transition: background 0.15s ease, color 0.15s ease;
    }

    .rciam-subnav a:hover {
      color: var(--rciam-text);
    }

    .rciam-subnav a[aria-current="page"] {
      background: var(--rciam-surface);
      color: var(--rciam-text);
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
    }

    .rciam-text-center {
      text-align: center;
      margin-top: 1.1rem;
      font-size: 0.875rem;
      color: var(--rciam-muted);
    }

    .rciam-panel {
      background: var(--rciam-surface-subtle);
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-input-radius);
      padding: 0.85rem;
      margin: 1rem 0;
    }

    .rciam-qr-box {
      display: flex;
      justify-content: center;
      margin: 1rem 0;
      padding: 0.85rem;
      background: #ffffff;
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-input-radius);
    }

    .rciam-copy-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      margin-top: 0.45rem;
    }

    .rciam-code-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.82rem;
      word-break: break-all;
      background: var(--rciam-input-bg);
      color: var(--rciam-text);
      padding: 0.4rem 0.55rem;
      border: 1px solid var(--rciam-border);
      border-radius: 6px;
      flex: 1;
      margin: 0;
      white-space: pre-wrap;
    }

    .rciam-scope-list {
      list-style: none;
      padding: 0;
      margin: 0.85rem 0 1.25rem;
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-input-radius);
      overflow: hidden;
    }

    .rciam-scope-item {
      padding: 0.65rem 0.85rem;
      background: var(--rciam-surface-subtle);
      border-bottom: 1px solid var(--rciam-border);
      font-size: 0.875rem;
    }

    .rciam-scope-item:last-child {
      border-bottom: 0;
    }

    .rciam-scope-name {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-weight: 600;
      color: var(--rciam-text);
    }

    .rciam-scope-desc {
      color: var(--rciam-muted);
      font-size: 0.82rem;
      margin-top: 0.15rem;
    }

    .rciam-footer {
      width: 100%;
      max-width: 440px;
      margin-top: 1.25rem;
      text-align: center;
      font-size: 0.78rem;
      color: var(--rciam-muted);
      display: flex;
      flex-direction: column;
      gap: 0.4rem;
    }

    .rciam-footer-links {
      display: flex;
      justify-content: center;
      flex-wrap: wrap;
      gap: 1rem;
    }

    .rciam-footer a {
      color: var(--rciam-muted);
      text-decoration: none;
    }

    .rciam-footer a:hover {
      color: var(--rciam-text);
      text-decoration: underline;
    }

    details.rciam-details {
      margin-top: 1rem;
      border: 1px solid var(--rciam-border);
      border-radius: var(--rciam-input-radius);
      padding: 0.6rem 0.85rem;
      background: var(--rciam-surface-subtle);
      font-size: 0.85rem;
    }

    details.rciam-details summary {
      cursor: pointer;
      font-weight: 600;
      color: var(--rciam-text);
    }
  </style>
</head>
<body>
  <div class="rciam-shell">
    <aside class="rciam-brand-panel" aria-label="Brand information">
      <div class="rciam-brand-panel-inner">
        {% if b.logo_url %}
        <img class="rciam-logo-img" src="{{ b.logo_url }}" alt="{{ b.logo_alt | default(brand_name) }}" />
        {% else %}
        <div class="rciam-monogram" aria-hidden="true">{{ brand_name[:1] | upper }}</div>
        {% endif %}
        <div class="rciam-brand-name">{{ brand_name }}</div>
        {% if b.tagline %}<div class="rciam-brand-tagline">{{ b.tagline }}</div>{% endif %}
      </div>
    </aside>

    <main class="rciam-main-panel">
      <div class="rciam-brand-header">
        {% if b.logo_url %}
        <img class="rciam-logo-img" src="{{ b.logo_url }}" alt="{{ b.logo_alt | default(brand_name) }}" />
        {% else %}
        <div class="rciam-monogram" aria-hidden="true">{{ brand_name[:1] | upper }}</div>
        {% endif %}
        <div class="rciam-brand-name">{{ brand_name }}</div>
        {% if b.tagline %}<div class="rciam-brand-tagline">{{ b.tagline }}</div>{% endif %}
      </div>

      <div class="card">
        {% block content %}{% endblock %}
      </div>

      {% if b.support_url or b.privacy_url or b.terms_url or b.footer_text %}
      <footer class="rciam-footer">
        {% if b.support_url or b.privacy_url or b.terms_url %}
        <div class="rciam-footer-links">
          {% if b.support_url %}<a href="{{ b.support_url }}" target="_blank" rel="noopener noreferrer">Support</a>{% endif %}
          {% if b.privacy_url %}<a href="{{ b.privacy_url }}" target="_blank" rel="noopener noreferrer">Privacy</a>{% endif %}
          {% if b.terms_url %}<a href="{{ b.terms_url }}" target="_blank" rel="noopener noreferrer">Terms</a>{% endif %}
        </div>
        {% endif %}
        {% if b.footer_text %}<div>{{ b.footer_text }}</div>{% endif %}
      </footer>
      {% endif %}
    </main>
  </div>
  <script>
  function togglePassword(inputId, btn) {
    const input = document.getElementById(inputId);
    if (!input) return;
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    btn.setAttribute('aria-pressed', isHidden ? 'true' : 'false');
    btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
    btn.innerHTML = isHidden
      ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>'
      : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  }
  </script>
</body>
</html>
"#;

const LOGIN_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Sign in to {{ tenant_name }}</h1>
<p class="rciam-subtitle">Enter your credentials to continue.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if show_password is not defined or show_password %}
<form method="post" action="/t/{{ tenant_slug }}/auth/login/form">
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="email">Username or Email</label>
  <input id="email" name="email" type="text" required autocomplete="username webauthn" placeholder="jdoe or you@example.com" value="{{ login_identifier | default('') }}" />
  <label for="password">Password</label>
  <div class="rciam-pw-wrap">
    <input id="password" name="password" type="password" required autocomplete="current-password" />
    <button type="button" class="rciam-pw-toggle" aria-label="Show password" aria-pressed="false" onclick="togglePassword('password', this)">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
    </button>
  </div>
  <button type="submit">Sign In</button>
  <p class="rciam-text-center" style="margin-top:0.75rem;font-size:0.875rem;">
    <a href="/t/{{ tenant_slug }}/auth/password-reset" class="rciam-link">Forgot password?</a>
    &middot;
    <a href="/t/{{ tenant_slug }}/auth/forgot-username" class="rciam-link">Forgot username?</a>
  </p>
</form>
{% endif %}
{% if show_passkey is not defined or show_passkey %}
{% if show_password is not defined or show_password %}<div class="rciam-divider">or</div>{% endif %}
<div id="passkeyError" class="error" role="alert" style="display:none;">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span id="passkeyErrorText"></span>
</div>
<button type="button" id="passkeyBtn" class="secondary" onclick="signInWithPasskey()">Sign in with Passkey</button>
{% endif %}
{% if idps %}
<div class="rciam-divider">Or continue with</div>
{% for idp in idps %}
<a href="/t/{{ tenant_slug }}/federation/{{ idp.protocol }}/{{ idp.slug }}/login?{{ return_to_encoded | default('') }}" class="rciam-idp-btn">
  {{ idp.display_name }}
</a>
{% endfor %}
{% endif %}
{% if self_registration_enabled %}
<p class="rciam-text-center">
  Don't have an account?
  <a href="/t/{{ tenant_slug }}/auth/register?{{ return_to_encoded | default('') }}" class="rciam-link">Create an account</a>
</p>
{% endif %}
<script>
function showPasskeyError(msg) {
  const box = document.getElementById('passkeyError');
  const txt = document.getElementById('passkeyErrorText');
  if (!box || !txt) return;
  txt.textContent = msg;
  box.style.display = msg ? 'flex' : 'none';
}
function b64uToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}
function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function normalizeGetOptions(opts) {
  const pk = opts.publicKey ? { ...opts.publicKey } : { ...opts };
  if (typeof pk.challenge === 'string') pk.challenge = b64uToBuf(pk.challenge);
  if (Array.isArray(pk.allowCredentials)) {
    pk.allowCredentials = pk.allowCredentials.map(c => ({
      ...c,
      id: typeof c.id === 'string' ? b64uToBuf(c.id) : c.id,
    }));
  }
  return pk;
}
function serializeAssertion(cred) {
  return {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    response: {
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      signature: bufToB64u(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
    },
    extensions: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  };
}
let passkeyAbort = null;
async function signInWithPasskey(conditional) {
  if (!window.PublicKeyCredential) {
    if (!conditional) showPasskeyError('Passkeys are not supported in this browser.');
    return;
  }
  if (!conditional) showPasskeyError('');
  const btn = document.getElementById('passkeyBtn');
  const origLabel = btn ? btn.textContent : '';
  if (!conditional && btn) { btn.disabled = true; btn.textContent = 'Signing in…'; }
  try {
    if (passkeyAbort) passkeyAbort.abort();
    passkeyAbort = new AbortController();
    const start = await fetch('/t/{{ tenant_slug }}/auth/webauthn/authenticate/options', {
      method: 'POST', headers: {'Content-Type': 'application/json'}
    });
    if (!start.ok) {
      if (!conditional) showPasskeyError('Passkey sign-in is unavailable. Try your password instead.');
      return;
    }
    const { challenge_id, options } = await start.json();
    const req = { publicKey: normalizeGetOptions(options), signal: passkeyAbort.signal };
    if (conditional) req.mediation = 'conditional';
    const cred = await navigator.credentials.get(req);
    if (!cred) {
      if (!conditional) showPasskeyError('Passkey sign-in was cancelled.');
      return;
    }
    const fin = await fetch('/t/{{ tenant_slug }}/auth/webauthn/authenticate/verify', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ challenge_id, response: serializeAssertion(cred) })
    });
    if (fin.ok) { window.location.href = '{{ return_to | default("/t/" ~ tenant_slug ~ "/account/security") }}'; }
    else if (!conditional) { showPasskeyError('Passkey verification failed. Please try again or use your password.'); }
  } catch (err) {
    if (conditional || (err && err.name === 'AbortError')) return;
    if (err && err.name === 'NotAllowedError') showPasskeyError('Passkey sign-in was cancelled or timed out.');
    else showPasskeyError('Passkey sign-in failed. Please try another method.');
  } finally {
    if (!conditional && btn) { btn.disabled = false; btn.textContent = origLabel; }
  }
}
// Feature-detect conditional mediation (passkey autofill).
if (window.PublicKeyCredential && PublicKeyCredential.isConditionalMediationAvailable) {
  PublicKeyCredential.isConditionalMediationAvailable().then(ok => {
    if (ok) signInWithPasskey(true);
  }).catch(() => {});
}
// Helper for WebAuthn Signal API (drops revoked passkeys in supporting password managers).
window.rciamSignalUnknownCredential = async function(rpId, credentialId) {
  if (window.PublicKeyCredential && PublicKeyCredential.signalUnknownCredential) {
    try { await PublicKeyCredential.signalUnknownCredential({ rpId, credentialId }); } catch (_) {}
  }
};
</script>
{% endblock %}
"#;

const MFA_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Two-Factor Verification</h1>
<p class="rciam-subtitle">Enter the verification code to finish signing in.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if email_otp_sent %}
<div class="info" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
  <span>A one-time verification code has been sent to your email.</span>
</div>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/mfa/verify">
  {% if pending_id %}<input type="hidden" name="pending_id" value="{{ pending_id }}" />{% endif %}
  {% if flow_session_id %}<input type="hidden" name="flow_session_id" value="{{ flow_session_id }}" />{% endif %}
  {% if node_id %}<input type="hidden" name="node_id" value="{{ node_id }}" />{% endif %}
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="method">Verification Method</label>
  {% set active_method = method | default('totp') %}
  <select id="method" name="method">
    <option value="{{ active_method }}" selected>{% if active_method == 'totp' %}Authenticator App (TOTP){% elif active_method == 'email_otp' %}Email Verification Code (lower assurance, not phishing-resistant){% else %}{{ active_method }}{% endif %}</option>
    <option value="recovery_code">Recovery Code</option>
  </select>
  <label for="code">Verification or Recovery Code</label>
  <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required autofocus placeholder="00000000 or XXXX-XXXX" />
  <button type="submit">Verify</button>
</form>
{% endblock %}
"#;

const MFA_ENROLL_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Set Up Two-Factor Authentication</h1>
<p class="rciam-subtitle">Protect your account with an authenticator app.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if otpauth_uri %}
  {% if qr_svg %}
  <p style="font-size:0.9rem;color:var(--rciam-muted);margin:0 0 0.5rem;">Scan this QR code with your authenticator app:</p>
  <div class="rciam-qr-box">
    {{ qr_svg | safe }}
  </div>
  {% endif %}
  <div class="rciam-panel">
    <div style="font-size:0.8rem;font-weight:600;color:var(--rciam-text);margin-bottom:0.4rem;">Manual entry</div>
    {% if totp_secret %}
    <div class="rciam-copy-row">
      <code id="totp-secret" class="rciam-code-box">{{ totp_secret }}</code>
      <button type="button" class="secondary btn-inline" onclick="copyEnrollValue('totp-secret', this)">Copy Key</button>
    </div>
    {% endif %}
    <div class="rciam-copy-row">
      <pre id="otpauth-uri" class="rciam-code-box">{{ otpauth_uri }}</pre>
      <button type="button" class="secondary btn-inline" onclick="copyEnrollValue('otpauth-uri', this)">Copy URI</button>
    </div>
  </div>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/mfa/enroll">
  <input type="hidden" name="flow_session_id" value="{{ flow_session_id | default('') }}" />
  <input type="hidden" name="node_id" value="{{ node_id | default('') }}" />
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="code">6-digit Code</label>
  <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required autofocus placeholder="000000" />
  <button type="submit">Confirm Enrollment</button>
</form>
<script>
function copyEnrollValue(elementId, btn) {
  const el = document.getElementById(elementId);
  if (!el) return;
  const text = (el.textContent || '').trim();
  const done = () => {
    const prev = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = prev; }, 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  } else {
    fallbackCopy(text, done);
  }
}
function fallbackCopy(text, done) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); done(); } catch (_) {}
  document.body.removeChild(ta);
}
</script>
{% endblock %}
"#;

const CUSTOM_STEP_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>{{ title | default('Additional Verification') }}</h1>
<p class="rciam-subtitle">Please complete the requested information below.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/flow/custom">
  <input type="hidden" name="flow_session_id" value="{{ flow_session_id | default('') }}" />
  <input type="hidden" name="node_id" value="{{ node_id | default('') }}" />
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  {% for field in prompt_fields %}
  <label for="{{ field.name }}">{{ field.label | default(field.name) }}</label>
  <input id="{{ field.name }}" name="{{ field.name }}" type="{{ field.kind | default('text') }}" />
  {% endfor %}
  <button type="submit">Continue</button>
</form>
{% endblock %}
"#;

const IDENTIFIER_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Sign in to {{ tenant_name }}</h1>
  <p class="rciam-subtitle">Enter your username or email address to continue.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/login/form">
  <input type="hidden" name="flow_session_id" value="{{ flow_session_id | default('') }}" />
  <input type="hidden" name="node_id" value="{{ node_id | default('') }}" />
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="email">Username or Email</label>
  <input id="email" name="email" type="text" required autofocus autocomplete="username" placeholder="jdoe or you@example.com" />
  <button type="submit">Continue</button>
</form>
{% endblock %}
"#;

const ACCOUNT_PASSWORD_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<nav class="rciam-subnav" aria-label="Account navigation">
  <a href="/t/{{ tenant_slug }}/account/security">Security &amp; MFA</a>
  <a href="/t/{{ tenant_slug }}/account/password" aria-current="page">Password</a>
</nav>
<h1>Change Password ({{ tenant_name }})</h1>
<p class="rciam-subtitle">Choose a strong password for your account.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if message %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>{{ message }}</span>
</div>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/account/password">
  <label for="current_password">Current Password</label>
  <div class="rciam-pw-wrap">
    <input id="current_password" name="current_password" type="password" required autocomplete="current-password" />
    <button type="button" class="rciam-pw-toggle" aria-label="Show password" aria-pressed="false" onclick="togglePassword('current_password', this)">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
    </button>
  </div>
  <label for="new_password">New Password (min 8 chars)</label>
  <div class="rciam-pw-wrap">
    <input id="new_password" name="new_password" type="password" minlength="8" required autocomplete="new-password" />
    <button type="button" class="rciam-pw-toggle" aria-label="Show password" aria-pressed="false" onclick="togglePassword('new_password', this)">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
    </button>
  </div>
  <button type="submit">Update Password</button>
</form>
<p class="rciam-text-center">
  <a href="/t/{{ tenant_slug }}/account/security" class="rciam-link">Back to Account Security</a>
</p>
{% endblock %}
"#;

const ACCOUNT_SECURITY_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<nav class="rciam-subnav" aria-label="Account navigation">
  <a href="/t/{{ tenant_slug }}/account/security" aria-current="page">Security &amp; MFA</a>
  <a href="/t/{{ tenant_slug }}/account/password">Password</a>
</nav>
<h1>Account Security ({{ tenant_name }})</h1>
<p class="rciam-subtitle">Manage your two-factor authentication and password settings.</p>
{% if message %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>{{ message }}</span>
</div>
{% endif %}
{% if otpauth_uri %}
  {% if qr_svg %}
  <p style="font-size:0.9rem;color:var(--rciam-muted);margin:0 0 0.5rem;">Scan this QR code with your authenticator app:</p>
  <div class="rciam-qr-box">
    {{ qr_svg | safe }}
  </div>
  {% endif %}
  <div class="rciam-panel">
    <div style="font-size:0.8rem;font-weight:600;color:var(--rciam-text);margin-bottom:0.4rem;">Manual entry</div>
    {% if secret %}
    <div class="rciam-copy-row">
      <code id="totp-secret" class="rciam-code-box">{{ secret }}</code>
      <button type="button" class="secondary btn-inline" onclick="copyEnrollValue('totp-secret', this)">Copy Key</button>
    </div>
    {% endif %}
    <div class="rciam-copy-row">
      <pre id="otpauth-uri" class="rciam-code-box">{{ otpauth_uri }}</pre>
      <button type="button" class="secondary btn-inline" onclick="copyEnrollValue('otpauth-uri', this)">Copy URI</button>
    </div>
  </div>
  <form method="post" action="/t/{{ tenant_slug }}/account/mfa/totp/confirm">
    <label for="code">Verification Code</label>
    <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required placeholder="000000" />
    <button type="submit">Confirm TOTP</button>
  </form>
  <script>
  function copyEnrollValue(elementId, btn) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const text = (el.textContent || '').trim();
    const done = () => {
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = prev; }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => {});
    }
  }
  </script>
{% else %}
  <div class="rciam-panel" role="status">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;">
      <span style="font-size:0.9rem;font-weight:600;color:var(--rciam-text);">Authenticator App (TOTP)</span>
      {% if totp_enrolled %}
      <span style="font-size:0.8rem;font-weight:600;color:var(--rciam-ok-text);background:var(--rciam-ok-bg);border:1px solid var(--rciam-ok-border);padding:0.15rem 0.55rem;border-radius:999px;">Enrolled</span>
      {% else %}
      <span style="font-size:0.8rem;font-weight:600;color:var(--rciam-muted);background:var(--rciam-input-bg);border:1px solid var(--rciam-border);padding:0.15rem 0.55rem;border-radius:999px;">Not enrolled</span>
      {% endif %}
    </div>
    <p style="font-size:0.82rem;color:var(--rciam-muted);margin:0.4rem 0 0;">
      {% if totp_enrolled %}
      Your account is protected with a verified authenticator app.
      {% else %}
      Add an authenticator app to enable time-based one-time verification codes.
      {% endif %}
    </p>
  </div>
  <form method="post" action="/t/{{ tenant_slug }}/account/mfa/totp/start">
    {% if totp_enrolled %}
    <button type="submit" class="secondary">Re-enroll Authenticator App (TOTP)</button>
    {% else %}
    <button type="submit">Enroll Authenticator App (TOTP)</button>
    {% endif %}
  </form>
{% endif %}
<p class="rciam-text-center">
  <a href="/t/{{ tenant_slug }}/account/password" class="rciam-link">Change Password</a>
</p>
<section aria-labelledby="devices-heading" style="margin-top:1.25rem;">
  <h2 id="devices-heading" style="font-size:1rem;margin:0 0 0.5rem;">Your Security Devices</h2>
  <div id="passkey-nudge" class="info" role="status" style="display:none;margin-bottom:0.75rem;">
    <span>Add a passkey for faster, phishing-resistant sign-in.</span>
  </div>
  <div id="device-status" role="status" aria-live="polite" style="font-size:0.85rem;margin-bottom:0.5rem;"></div>
  <ul id="device-list" style="list-style:none;padding:0;margin:0 0 0.75rem;display:flex;flex-direction:column;gap:0.5rem;"></ul>
  <div style="display:flex;flex-wrap:wrap;gap:0.5rem;">
    <button type="button" class="secondary" onclick="rciamEnrollWebAuthn(false)">Add Passkey</button>
    <button type="button" class="secondary" onclick="rciamEnrollWebAuthn(true)">Add Security Key</button>
  </div>
</section>
<script>
(function() {
  const base = '/t/{{ tenant_slug }}/account/authenticators';
  const statusEl = document.getElementById('device-status');
  const listEl = document.getElementById('device-list');
  const nudgeEl = document.getElementById('passkey-nudge');
  function setMsg(msg) { if (statusEl) statusEl.textContent = msg || ''; }
  function b64uToBuf(s) {
    const pad = '='.repeat((4 - (s.length % 4)) % 4);
    const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }
  function bufToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  async function loadDevices() {
    if (!listEl) return;
    try {
      const res = await fetch(base);
      if (!res.ok) return;
      const items = await res.json();
      const hasPasskey = items.some(i => i.status === 'active' && (i.kind === 'passkey' || i.kind === 'security_key'));
      if (nudgeEl && !hasPasskey && window.PublicKeyCredential) nudgeEl.style.display = 'flex';
      listEl.innerHTML = '';
      for (const item of items) {
        const li = document.createElement('li');
        li.className = 'rciam-panel';
        li.style.cssText = 'display:flex;flex-direction:column;gap:0.35rem;';
        const syncTag = item.synced === true ? 'Synced' : (item.device_bound === true ? 'Device-bound' : '');
        const meta = [item.kind, item.status, syncTag].filter(Boolean).join(' · ');
        const title = document.createElement('div');
        title.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;';
        const strong = document.createElement('strong');
        strong.textContent = item.name;
        const badge = document.createElement('span');
        badge.style.cssText = 'font-size:0.75rem;color:var(--rciam-muted);';
        badge.textContent = meta;
        title.append(strong, badge);
        li.appendChild(title);
        if (item.status !== 'revoked') {
          const actions = document.createElement('div');
          actions.style.cssText = 'display:flex;flex-wrap:wrap;gap:0.4rem;';
          const renameBtn = document.createElement('button');
          renameBtn.type = 'button'; renameBtn.className = 'secondary btn-inline'; renameBtn.textContent = 'Rename';
          renameBtn.onclick = async () => {
            const name = prompt('New name for authenticator:', item.name);
            if (!name) return;
            const r = await fetch(base + '/' + item.id, { method: 'PATCH', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ name }) });
            setMsg(r.ok ? 'Authenticator renamed.' : 'Could not rename authenticator.');
            if (r.ok) loadDevices();
          };
          const removeBtn = document.createElement('button');
          removeBtn.type = 'button'; removeBtn.className = 'secondary btn-inline'; removeBtn.textContent = 'Remove';
          removeBtn.onclick = async () => {
            if (!confirm('Remove "' + item.name + '"?')) return;
            const r = await fetch(base + '/' + item.id, { method: 'DELETE' });
            if (r.ok) {
              const out = await r.json();
              if (out.credential_id_b64u && out.rp_id && window.PublicKeyCredential && PublicKeyCredential.signalUnknownCredential) {
                try { await PublicKeyCredential.signalUnknownCredential({ rpId: out.rp_id, credentialId: out.credential_id_b64u }); } catch (_) {}
              }
              setMsg('Authenticator removed.'); loadDevices();
            } else { setMsg('Cannot remove authenticator (step-up or last-factor rule).'); }
          };
          const lostBtn = document.createElement('button');
          lostBtn.type = 'button'; lostBtn.className = 'secondary btn-inline'; lostBtn.textContent = 'Lost Device';
          lostBtn.onclick = async () => {
            if (!confirm('Revoke "' + item.name + '" and sign out all sessions?')) return;
            const r = await fetch(base + '/' + item.id + '?revoke_sessions=true&reason=lost_device', { method: 'DELETE' });
            setMsg(r.ok ? 'Device revoked and all sessions signed out.' : 'Action blocked by policy.');
            if (r.ok) loadDevices();
          };
          actions.append(renameBtn, removeBtn, lostBtn);
          li.appendChild(actions);
        }
        listEl.appendChild(li);
      }
    } catch (_) {}
  }
  window.rciamEnrollWebAuthn = async function(securityKey) {
    if (!window.PublicKeyCredential) { setMsg('Passkeys are not supported in this browser.'); return; }
    try {
      const start = await fetch(base + '/webauthn/options', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ security_key: securityKey })
      });
      if (!start.ok) { setMsg('Enrollment unavailable or recent sign-in required.'); return; }
      const { challenge_id, options } = await start.json();
      const pk = options.publicKey ? { ...options.publicKey } : { ...options };
      if (typeof pk.challenge === 'string') pk.challenge = b64uToBuf(pk.challenge);
      if (pk.user && typeof pk.user.id === 'string') pk.user = { ...pk.user, id: b64uToBuf(pk.user.id) };
      if (Array.isArray(pk.excludeCredentials)) pk.excludeCredentials = pk.excludeCredentials.map(c => ({ ...c, id: b64uToBuf(c.id) }));
      const cred = await navigator.credentials.create({ publicKey: pk });
      const payload = {
        id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
        response: { attestationObject: bufToB64u(cred.response.attestationObject), clientDataJSON: bufToB64u(cred.response.clientDataJSON) },
        extensions: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
      };
      const fin = await fetch(base + '/webauthn/verify', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ challenge_id, security_key: securityKey, name: securityKey ? 'Security Key' : 'Passkey', response: payload })
      });
      setMsg(fin.ok ? 'Device added.' : 'Enrollment failed.');
      if (fin.ok) loadDevices();
    } catch (e) { setMsg('Enrollment cancelled or failed.'); }
  };
  loadDevices();
})();
</script>
<section aria-labelledby="identities-heading" style="margin-top:1.5rem;">
  <h2 id="identities-heading" style="font-size:1rem;margin:0 0 0.5rem;">Connected Identity Providers</h2>
  <div id="identity-status" role="status" aria-live="polite" style="font-size:0.85rem;margin-bottom:0.5rem;"></div>
  <ul id="identity-list" style="list-style:none;padding:0;margin:0 0 0.75rem;display:flex;flex-direction:column;gap:0.5rem;"></ul>
  <div id="identity-link-actions" style="display:flex;flex-wrap:wrap;gap:0.5rem;"></div>
</section>
<script>
(function() {
  const base = '/t/{{ tenant_slug }}/account/identities';
  const statusEl = document.getElementById('identity-status');
  const listEl = document.getElementById('identity-list');
  const actionsEl = document.getElementById('identity-link-actions');
  function setMsg(msg) { if (statusEl) statusEl.textContent = msg || ''; }
  const params = new URLSearchParams(window.location.search);
  if (params.get('linked')) {
    setMsg('Linked identity provider "' + params.get('linked') + '".');
  }
  async function loadIdentities() {
    if (!listEl || !actionsEl) return;
    try {
      const res = await fetch(base);
      if (!res.ok) {
        setMsg('Unable to load connected identity providers. Please refresh and try again.');
        return;
      }
      const data = await res.json();
      listEl.innerHTML = '';
      const linked = Array.isArray(data.linked) ? data.linked : [];
      if (!linked.length) {
        const empty = document.createElement('li');
        empty.style.cssText = 'font-size:0.85rem;color:var(--rciam-muted);';
        empty.textContent = 'No external identity providers linked.';
        listEl.appendChild(empty);
      }
      for (const item of linked) {
        const li = document.createElement('li');
        li.className = 'rciam-panel';
        li.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;';
        const info = document.createElement('div');
        const strong = document.createElement('strong');
        strong.textContent = item.idp_display_name || item.idp_slug || item.idp_id;
        const meta = document.createElement('div');
        meta.style.cssText = 'font-size:0.78rem;color:var(--rciam-muted);';
        meta.textContent = [item.email || '', item.external_subject].filter(Boolean).join(' · ');
        info.append(strong, meta);
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary btn-inline';
        btn.textContent = 'Unlink';
        btn.onclick = async () => {
          if (!confirm('Unlink "' + strong.textContent + '" from your account?')) return;
          const r = await fetch(base + '/' + encodeURIComponent(item.id), { method: 'DELETE' });
          if (r.ok) {
            setMsg('Identity provider unlinked.');
            loadIdentities();
          } else {
            let msg = 'Could not unlink identity provider.';
            try {
              const err = await r.json();
              if (err && (err.error_description || err.message || err.error)) {
                msg = err.error_description || err.message || err.error;
              }
            } catch (_) {}
            setMsg(msg);
          }
        };
        li.append(info, btn);
        listEl.appendChild(li);
      }
      actionsEl.innerHTML = '';
      const available = Array.isArray(data.available_idps) ? data.available_idps : [];
      for (const idp of available) {
        if (idp.already_linked) continue;
        const a = document.createElement('a');
        a.href = base + '/link/' + encodeURIComponent(idp.slug);
        a.className = 'rciam-btn secondary btn-inline';
        a.style.textDecoration = 'none';
        a.textContent = 'Link ' + idp.display_name;
        actionsEl.appendChild(a);
      }
    } catch (_) {
      setMsg('Unable to load connected identity providers. Please refresh and try again.');
    }
  }
  loadIdentities();
})();
</script>
{% endblock %}
"#;

const FEDERATION_LINK_CONFIRM_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Link Your Account ({{ tenant_name }})</h1>
<p class="rciam-subtitle">
  An account with email <strong>{{ email }}</strong> already exists.
  Confirm your identity to link <strong>{{ idp_display_name }}</strong>.
</p>
{% if not email_verified %}
<div class="info" role="status" style="margin-bottom:0.75rem;">
  <span>The identity provider did not verify this email address. Explicit confirmation is required to protect your account.</span>
</div>
{% endif %}
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if has_active_session_for_user %}
<form method="post" action="/t/{{ tenant_slug }}/federation/link/confirm">
  <input type="hidden" name="pending_token" value="{{ pending_token }}" />
  <button type="submit">Confirm &amp; Link {{ idp_display_name }}</button>
</form>
{% elif has_password %}
<form method="post" action="/t/{{ tenant_slug }}/federation/link/confirm">
  <input type="hidden" name="pending_token" value="{{ pending_token }}" />
  <label for="password">Existing Account Password</label>
  <input id="password" name="password" type="password" required autocomplete="current-password" />
  <button type="submit">Sign In &amp; Link {{ idp_display_name }}</button>
</form>
{% else %}
<div class="info" role="status">
  <span>This account does not have a local password. Sign in with your existing method and link <strong>{{ idp_display_name }}</strong> from <a href="/t/{{ tenant_slug }}/account/security" class="rciam-link">Account Security</a>.</span>
</div>
{% endif %}
<p class="rciam-text-center">
  <a href="/t/{{ tenant_slug }}/auth/login" class="rciam-link">Cancel and return to Sign In</a>
</p>
{% endblock %}
"#;

const DEVICE_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Authorize Device ({{ tenant_name }})</h1>
<p class="rciam-subtitle">Confirm the code shown on your device.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if message %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>{{ message }}</span>
</div>
{% endif %}
{% if scopes %}
<p style="font-size:0.875rem;color:var(--rciam-muted);margin:0 0 0.5rem;">Requested permissions:</p>
<ul class="rciam-scope-list">
  {% for sc in scopes %}
  <li class="rciam-scope-item"><span class="rciam-scope-name">{{ sc }}</span></li>
  {% endfor %}
</ul>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/oauth/device">
  <label for="user_code">Device Code</label>
  <input id="user_code" name="user_code" type="text" value="{{ user_code | default('') }}" required autocomplete="off" style="text-transform:uppercase;letter-spacing:0.08em;font-weight:600;" />
  <div class="rciam-btn-row">
    <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
    <button type="submit" name="decision" value="approve">Approve Device</button>
  </div>
</form>
{% endblock %}
"#;

const INVITATION_ACCEPT_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{{ tenant_name }} — Organization Invitation{% endblock %}
{% block content %}
<h1>Organization Invitation</h1>
{% if org_name %}
<p class="rciam-subtitle">
  You have been invited to join <strong>{{ org_name }}</strong>
  {% if org_slug %}(<code>{{ org_slug }}</code>){% endif %} on <strong>{{ tenant_name }}</strong>.
</p>
{% endif %}
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if message %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>{{ message }}</span>
</div>
{% endif %}
{% if can_accept %}
{% if invite_email %}
<p class="rciam-subtitle">Invited email: <code>{{ invite_email }}</code></p>
{% endif %}
<form method="post" action="/t/{{ tenant_slug }}/auth/invitations/accept">
  <input type="hidden" name="token" value="{{ token | default('') }}" />
  <button type="submit">Accept Invitation</button>
</form>
{% elif not accepted and not error and login_url %}
<p class="rciam-subtitle">Sign in with your verified account (<code>{{ invite_email }}</code>) to accept this invitation.</p>
<a href="{{ login_url }}" class="rciam-idp-btn">Sign in to Accept Invitation</a>
{% endif %}
<p class="rciam-text-center" style="margin-top:1rem;">
  <a href="/t/{{ tenant_slug }}/account/security" class="rciam-link">Go to Account Security</a>
</p>
{% endblock %}
"#;

const CONSENT_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Authorize {{ client_name }}</h1>
<p class="rciam-subtitle">
  <strong>{{ client_name }}</strong> (<code>{{ client_id }}</code>) is requesting access to your
  <strong>{{ tenant_name }}</strong>{% if organization_name %} (<strong>{{ organization_name }}</strong>){% endif %} account.
</p>
<ul class="rciam-scope-list">
  {% for sc in scopes %}
  <li class="rciam-scope-item">
    <div class="rciam-scope-name">{{ sc.name }}</div>
    {% if sc.description %}<div class="rciam-scope-desc">{{ sc.description }}</div>{% endif %}
  </li>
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
  {% if organization %}<input type="hidden" name="organization" value="{{ organization }}" />{% endif %}
  {% if request_uri %}<input type="hidden" name="request_uri" value="{{ request_uri }}" />{% endif %}
  <div class="rciam-btn-row">
    <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
    <button type="submit" name="decision" value="approve">Allow</button>
  </div>
</form>
{% endblock %}
"#;

const REGISTER_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{{ tenant_name }} — Create Account{% endblock %}
{% block content %}
<h1>Create your {{ tenant_name }} account</h1>
<p class="rciam-subtitle">Fill in your details to get started.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if message %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>{{ message }}</span>
</div>
<p class="rciam-text-center">
  Didn't receive an email?
  <a href="/t/{{ tenant_slug }}/auth/verify-email?{{ return_to_encoded | default('') }}" class="rciam-link">Resend verification email</a>
</p>
<p class="rciam-text-center">
  <a href="/t/{{ tenant_slug }}/auth/login?{{ return_to_encoded | default('') }}" class="rciam-link">Back to Sign In</a>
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

  <label for="given_name">First name *</label>
  <input id="given_name" name="given_name" type="text" required autocomplete="given-name" />

  <label for="family_name">Last name *</label>
  <input id="family_name" name="family_name" type="text" required autocomplete="family-name" />

  <label for="name">Full name (optional)</label>
  <input id="name" name="name" type="text" autocomplete="name" placeholder="Defaults to first + last name" />

  <label for="preferred_username">Preferred Username</label>
  <input id="preferred_username" name="preferred_username" type="text" autocomplete="username" />

  <details class="rciam-details">
    <summary>Additional OIDC Profile Details (optional)</summary>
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
  <div class="rciam-pw-wrap">
    <input id="password" name="password" type="password" required autocomplete="new-password" oninput="updatePasswordFeedback()" />
    <button type="button" class="rciam-pw-toggle" aria-label="Show password" aria-pressed="false" onclick="togglePassword('password', this)">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
    </button>
  </div>

  <div id="pwRules" class="rciam-panel" style="font-size:0.8rem;margin:0.65rem 0 0;">
    <div style="font-weight:600;margin-bottom:0.35rem;color:var(--rciam-text);">Password requirements:</div>
    <div id="rule-length" style="color:var(--rciam-muted);">• At least {{ password_policy.min_length }} characters (max {{ password_policy.max_length }})</div>
    {% if password_policy.require_uppercase %}<div id="rule-upper" style="color:var(--rciam-muted);">• At least one uppercase letter (A-Z)</div>{% endif %}
    {% if password_policy.require_lowercase %}<div id="rule-lower" style="color:var(--rciam-muted);">• At least one lowercase letter (a-z)</div>{% endif %}
    {% if password_policy.require_digit %}<div id="rule-digit" style="color:var(--rciam-muted);">• At least one digit (0-9)</div>{% endif %}
    {% if password_policy.require_special %}<div id="rule-special" style="color:var(--rciam-muted);">• At least one special character</div>{% endif %}
    {% if password_policy.disallow_email_substring %}<div id="rule-email" style="color:var(--rciam-muted);">• Must not contain your email address</div>{% endif %}
  </div>

  <label for="password_confirm">Confirm Password *</label>
  <div class="rciam-pw-wrap">
    <input id="password_confirm" name="password_confirm" type="password" required autocomplete="new-password" oninput="updatePasswordFeedback()" />
    <button type="button" class="rciam-pw-toggle" aria-label="Show password" aria-pressed="false" onclick="togglePassword('password_confirm', this)">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
    </button>
  </div>
  <div id="pwMatchMsg" style="font-size:0.8rem;margin-top:0.3rem;"></div>

  {% if captcha_enabled %}
  <div class="rciam-panel">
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
  <div id="pwSubmitStatus" role="status" aria-live="polite" style="font-size:0.8rem;color:var(--rciam-muted);margin-top:0.45rem;min-height:1.1em;"></div>
</form>
<p class="rciam-text-center">
  Already have an account?
  <a href="/t/{{ tenant_slug }}/auth/login?{{ return_to_encoded | default('') }}" class="rciam-link">Sign In</a>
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
  el.style.color = ok ? 'var(--rciam-ok-text)' : 'var(--rciam-error-text)';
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
    matchEl.style.color = matches ? 'var(--rciam-ok-text)' : 'var(--rciam-error-text)';
    allOk = allOk && matches;
  } else {
    matchEl.textContent = '';
  }
  const btn = document.getElementById('submitBtn');
  const statusEl = document.getElementById('pwSubmitStatus');
  if (btn && pw.length > 0) {
    btn.disabled = !allOk;
    btn.style.opacity = allOk ? '1' : '0.6';
    if (statusEl) {
      statusEl.textContent = allOk
        ? ''
        : 'Complete all password requirements and confirm your password to continue.';
    }
  } else if (statusEl) {
    statusEl.textContent = '';
  }
}
</script>
{% endif %}
{% endblock %}
"#;

const PASSWORD_RESET_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Reset your password</h1>
{% if submitted %}
<div class="ok" role="status">
  <span>If an account matches that identifier, password reset instructions have been sent.</span>
</div>
{% else %}
<p class="rciam-subtitle">Enter your username or email address and we will send reset instructions if an account matches.</p>
<form method="post" action="{{ issuer_base }}/auth/password-reset/form">
  <label for="identifier">Username or Email</label>
  <input id="identifier" name="identifier" type="text" required autocomplete="username" autofocus />
  <button type="submit">Send reset link</button>
</form>
{% endif %}
<p class="rciam-text-center" style="margin-top:0.75rem;font-size:0.875rem;">
  <a href="{{ issuer_base }}/auth/login" class="rciam-link">Back to sign in</a>
</p>
{% endblock %}
"#;

const PASSWORD_RESET_CONFIRM_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
{% if completed %}
<h1>Password updated</h1>
<div class="ok" role="status">
  <span>Your password has been updated. Existing sessions were signed out.</span>
</div>
<p class="rciam-text-center" style="margin-top:0.75rem;font-size:0.875rem;">
  <a href="{{ issuer_base }}/auth/login" class="rciam-link">Sign in with your new password</a>
</p>
{% else %}
<h1>Choose a new password</h1>
{% if error %}
<div class="error" role="alert">
  <span>{{ error }}</span>
</div>
{% endif %}
<form method="post" action="{{ issuer_base }}/auth/password-reset/confirm/form">
  <input type="hidden" name="token" value="{{ token | default('') }}" />
  <label for="new_password">New Password (min 8 characters)</label>
  <input id="new_password" name="new_password" type="password" minlength="8" required autocomplete="new-password" autofocus />
  <button type="submit">Reset password</button>
</form>
<p class="rciam-text-center" style="margin-top:0.75rem;font-size:0.875rem;">
  <a href="{{ issuer_base }}/auth/password-reset" class="rciam-link">Request a new reset link</a>
</p>
{% endif %}
{% endblock %}
"#;

const FORGOT_USERNAME_HTML: &str = r#"{% extends "base.html" %}
{% block content %}
<h1>Forgot your username?</h1>
{% if submitted %}
<div class="ok" role="status">
  <span>If an account matches that email address, your username reminder has been sent.</span>
</div>
{% else %}
<p class="rciam-subtitle">Enter the email address associated with your account and we will send your login username.</p>
<form method="post" action="{{ issuer_base }}/auth/forgot-username/form">
  <label for="email">Email address</label>
  <input id="email" name="email" type="email" required autocomplete="email" autofocus />
  <button type="submit">Send reminder</button>
</form>
{% endif %}
<p class="rciam-text-center" style="margin-top:0.75rem;font-size:0.875rem;">
  <a href="{{ issuer_base }}/auth/login" class="rciam-link">Back to sign in</a>
</p>
{% endblock %}
"#;

const VERIFY_EMAIL_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{{ tenant_name }} — Verify Email{% endblock %}
{% block content %}
<h1>Email Verification ({{ tenant_name }})</h1>
<p class="rciam-subtitle">Verify your email address to activate your account.</p>
{% if error %}
<div class="error" role="alert">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
  <span>{{ error }}</span>
</div>
{% endif %}
{% if message %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>{{ message }}</span>
</div>
<p class="rciam-text-center">
  <a href="/t/{{ tenant_slug }}/auth/login?{{ return_to_encoded | default('') }}" class="rciam-link">Continue to Sign In</a>
</p>
{% endif %}
{% if show_resend %}
<form method="post" action="/t/{{ tenant_slug }}/auth/verify-email/resend">
  <input type="hidden" name="return_to" value="{{ return_to | default('') }}" />
  <label for="email">Resend verification email</label>
  <input id="email" name="email" type="email" required placeholder="you@example.com" autocomplete="email" />
  <button type="submit">Send Verification Link</button>
</form>
{% endif %}
{% endblock %}
"#;

const FEDERATION_DRY_RUN_COMPLETE_HTML: &str = r#"{% extends "base.html" %}
{% block title %}{{ tenant_name }} — IDP Dry-Run Captured{% endblock %}
{% block content %}
<h1>Dry-Run Response Captured</h1>
<p class="rciam-subtitle">Return to the Admin Console to inspect full diagnostics for <code>{{ idp_slug }}</code>.</p>
{% if success %}
<div class="ok" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
  <span>Dry-Run Response Captured — Return to the Admin Console to inspect full diagnostics, decoded payloads, and claim mappings.</span>
</div>
{% else %}
<div class="info" role="status">
  <svg class="rciam-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
  <span>Dry-Run Response Captured — Upstream error or verification issue recorded. Return to the Admin Console to inspect full diagnostics and advice.</span>
</div>
{% endif %}
<p style="font-size:0.85rem;color:var(--rciam-muted);margin:0.5rem 0 0;">
  No user account or browser session was modified during this dry run.
</p>
<button type="button" onclick="window.close()">Close Window</button>
<script>
if (window.opener) {
  try {
    window.opener.postMessage({
      type: "rciam:idp-dry-run-complete",
      dry_run_id: {{ dry_run_id_json | safe }},
      idp_slug: {{ idp_slug_json | safe }},
      success: {% if success %}true{% else %}false{% endif %}
    }, "*");
  } catch (_) {}
}
</script>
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
        self.render_inner(tenant_slug, None, template_name, ctx)
    }

    pub fn render_with_branding(
        &self,
        tenant_slug: &str,
        branding: &TenantBranding,
        template_name: &str,
        ctx: Value,
    ) -> Result<String, DomainError> {
        self.render_inner(tenant_slug, Some(branding), template_name, ctx)
    }

    pub fn render_logout(
        &self,
        tenant: &Tenant,
        frontchannel_logout_urls: &[String],
        redirect_target: Option<&str>,
    ) -> Result<String, DomainError> {
        let redirect_target_json = redirect_target
            .map(|t| {
                serde_json::to_string(t)
                    .map(|s| s.replace("</", "<\\/"))
                    .map_err(|e| DomainError::Internal(format!("serialize redirect_target: {e}")))
            })
            .transpose()?;
        self.render_with_branding(
            tenant.slug.as_str(),
            &tenant.settings.branding,
            "logout.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => tenant.display_name.as_str(),
                frontchannel_logout_urls => Serde(frontchannel_logout_urls),
                redirect_target => redirect_target,
                redirect_target_json => redirect_target_json,
            },
        )
    }

    pub fn render_federation_dry_run_complete(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        dry_run_id: Uuid,
        success: bool,
    ) -> Result<String, DomainError> {
        let dry_run_id_str = dry_run_id.to_string();
        let dry_run_id_json = serde_json::to_string(&dry_run_id_str)
            .map_err(|e| DomainError::Internal(format!("serialize dry_run_id: {e}")))?
            .replace("</", "<\\/");
        let idp_slug_json = serde_json::to_string(idp_slug)
            .map_err(|e| DomainError::Internal(format!("serialize idp_slug: {e}")))?
            .replace("</", "<\\/");
        self.render_with_branding(
            tenant.slug.as_str(),
            &tenant.settings.branding,
            "federation_dry_run_complete.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => tenant.display_name.as_str(),
                idp_slug => idp_slug,
                dry_run_id => dry_run_id_str,
                dry_run_id_json => dry_run_id_json,
                idp_slug_json => idp_slug_json,
                success => success,
            },
        )
    }

    fn render_inner(
        &self,
        tenant_slug: &str,
        branding: Option<&TenantBranding>,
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
        if let Some(b) = branding {
            env.add_global("branding", Value::from(Serde(b)));
        }

        let builtins = [
            ("base.html", BASE_HTML),
            ("login.html", LOGIN_HTML),
            ("mfa.html", MFA_HTML),
            ("mfa_enroll.html", MFA_ENROLL_HTML),
            ("custom_step.html", CUSTOM_STEP_HTML),
            ("identifier.html", IDENTIFIER_HTML),
            ("account_password.html", ACCOUNT_PASSWORD_HTML),
            ("account_security.html", ACCOUNT_SECURITY_HTML),
            ("device.html", DEVICE_HTML),
            ("consent.html", CONSENT_HTML),
            ("register.html", REGISTER_HTML),
            ("verify_email.html", VERIFY_EMAIL_HTML),
            ("password_reset.html", PASSWORD_RESET_HTML),
            ("password_reset_confirm.html", PASSWORD_RESET_CONFIRM_HTML),
            ("forgot_username.html", FORGOT_USERNAME_HTML),
            (
                "federation_dry_run_complete.html",
                FEDERATION_DRY_RUN_COMPLETE_HTML,
            ),
            ("federation_link_confirm.html", FEDERATION_LINK_CONFIRM_HTML),
            ("logout.html", LOGOUT_HTML),
            ("invitation_accept.html", INVITATION_ACCEPT_HTML),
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

    #[test]
    fn renders_branding_tokens_and_presets() {
        let engine = TemplateEngine::new(None);
        let html = engine
            .render(
                "acme",
                "login.html",
                context! {
                    tenant_slug => "acme",
                    tenant_name => "Acme Corp",
                    branding => context! {
                        display_name => "Acme Identity",
                        tagline => "Zero-trust access for everyone",
                        favicon_url => "https://acme.example/favicon.ico",
                        logo_url => "https://acme.example/logo.svg",
                        logo_alt => "Acme Logo",
                        support_url => "https://acme.example/support",
                        privacy_url => "https://acme.example/privacy",
                        terms_url => "https://acme.example/terms",
                        footer_text => "© 2026 Acme Corp",
                        preset => "corporate",
                        color_mode => "dark",
                        layout => "split_screen",
                        border_radius => "pill",
                        font_family => "serif",
                        primary_color => "#123456",
                        accent_color => "#654321",
                    },
                },
            )
            .unwrap();
        assert!(html.contains(r#"data-preset="corporate""#));
        assert!(html.contains(r#"data-mode="dark""#));
        assert!(html.contains(r#"data-layout="split_screen""#));
        assert!(html.contains(r#"data-radius="pill""#));
        assert!(html.contains(r#"data-font="serif""#));
        assert!(html.contains("--rciam-primary:#123456;"));
        assert!(html.contains("--rciam-accent:#654321;"));
        assert!(html.contains(
            r#"<link rel="icon" href="https:&#x2f;&#x2f;acme.example&#x2f;favicon.ico" />"#
        ));
        assert!(html.contains("Acme Identity"));
        assert!(html.contains("Zero-trust access for everyone"));
        assert!(html.contains("acme.example&#x2f;support"));
        assert!(html.contains("acme.example&#x2f;privacy"));
        assert!(html.contains("acme.example&#x2f;terms"));
        assert!(html.contains("© 2026 Acme Corp"));
    }

    #[test]
    fn render_with_branding_applies_domain_struct() {
        use rciam_domain::models::tenant::{
            AuthLayout, BorderRadiusScale, ColorMode, FontFamily, ThemePreset,
        };
        let engine = TemplateEngine::new(None);
        let branding = TenantBranding {
            display_name: Some("Branded Tenant".into()),
            preset: ThemePreset::Minimal,
            color_mode: ColorMode::Light,
            layout: AuthLayout::SplitScreen,
            border_radius: BorderRadiusScale::Sharp,
            font_family: FontFamily::Mono,
            primary_color: Some("#0ea5e9".into()),
            ..TenantBranding::default()
        };
        let html = engine
            .render_with_branding(
                "acme",
                &branding,
                "login.html",
                context! {
                    tenant_slug => "acme",
                    tenant_name => "Acme",
                },
            )
            .unwrap();
        assert!(html.contains(r#"data-preset="minimal""#));
        assert!(html.contains(r#"data-mode="light""#));
        assert!(html.contains(r#"data-layout="split_screen""#));
        assert!(html.contains(r#"data-radius="sharp""#));
        assert!(html.contains(r#"data-font="mono""#));
        assert!(html.contains("--rciam-primary:#0ea5e9;"));
        assert!(html.contains("Branded Tenant"));
    }

    #[test]
    fn renders_all_screen_templates() {
        let engine = TemplateEngine::new(None);

        let screens: Vec<(&str, Value)> = vec![
            (
                "login.html",
                context! { tenant_slug => "t", tenant_name => "T", show_password => true, show_passkey => true, self_registration_enabled => true, idps => vec![context!{ protocol => "oidc", slug => "google", display_name => "Google" }] },
            ),
            (
                "identifier.html",
                context! { tenant_slug => "t", tenant_name => "T" },
            ),
            (
                "register.html",
                context! {
                    tenant_slug => "t",
                    tenant_name => "T",
                    password_policy => context! {
                        min_length => 8,
                        max_length => 128,
                        require_uppercase => true,
                        require_lowercase => true,
                        require_digit => true,
                        require_special => false,
                        disallow_email_substring => true,
                    },
                },
            ),
            (
                "verify_email.html",
                context! { tenant_slug => "t", tenant_name => "T", show_resend => true },
            ),
            (
                "mfa.html",
                context! { tenant_slug => "t", tenant_name => "T", pending_id => "p1", email_otp_sent => true },
            ),
            (
                "mfa_enroll.html",
                context! { tenant_slug => "t", tenant_name => "T", otpauth_uri => "otpauth://totp/x", totp_secret => "SECRET", qr_svg => "<svg/>" },
            ),
            (
                "custom_step.html",
                context! { tenant_slug => "t", tenant_name => "T", prompt_fields => vec![context!{ name => "pin", label => "PIN", kind => "text" }] },
            ),
            (
                "consent.html",
                context! { tenant_slug => "t", tenant_name => "T", client_id => "c1", client_name => "App", redirect_uri => "https://app/cb", scope => "openid", scopes => vec![context!{ name => "openid", description => "Sign in" }] },
            ),
            (
                "device.html",
                context! { tenant_slug => "t", tenant_name => "T", user_code => "ABCD-1234", scopes => vec!["openid"] },
            ),
            (
                "account_security.html",
                context! { tenant_slug => "t", tenant_name => "T" },
            ),
            (
                "federation_link_confirm.html",
                context! {
                    tenant_slug => "t",
                    tenant_name => "T",
                    pending_token => "tok",
                    idp_display_name => "Okta",
                    email => "alice@example.com",
                    email_verified => false,
                    has_password => true,
                    has_active_session_for_user => false,
                },
            ),
            (
                "account_password.html",
                context! { tenant_slug => "t", tenant_name => "T" },
            ),
            (
                "federation_dry_run_complete.html",
                context! {
                    tenant_slug => "t",
                    tenant_name => "T",
                    idp_slug => "okta",
                    dry_run_id_json => "\"00000000-0000-0000-0000-000000000000\"",
                    idp_slug_json => "\"okta\"",
                    success => true,
                },
            ),
            (
                "logout.html",
                context! {
                    tenant_slug => "t",
                    tenant_name => "Tenant",
                    frontchannel_logout_urls => Serde(&Vec::<String>::new()),
                    redirect_target => Option::<String>::None,
                    redirect_target_json => Option::<String>::None,
                },
            ),
        ];

        for (name, ctx) in screens {
            let html = engine.render("t", name, ctx).unwrap();
            assert!(html.contains("rciam-shell"), "missing shell in {name}");
        }
    }

    #[test]
    fn renders_federation_dry_run_complete_safely_with_post_message() {
        use chrono::Utc;
        use rciam_domain::models::tenant::TenantSettings;
        use rciam_domain::values::ids::TenantId;
        use rciam_domain::values::web::{IssuerUrl, TenantSlug};

        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev Tenant".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let engine = TemplateEngine::new(None);
        let dry_id = Uuid::nil();
        let html = engine
            .render_federation_dry_run_complete(&tenant, "okta-prod", dry_id, true)
            .unwrap();
        assert!(html.contains("Dry-Run Response Captured"));
        assert!(html.contains("Return to the Admin Console to inspect full diagnostics"));
        assert!(html.contains("Close Window"));
        assert!(html.contains(r#"type: "rciam:idp-dry-run-complete""#));
        assert!(html.contains(&format!(r#"dry_run_id: "{dry_id}""#)));
        assert!(html.contains(r#"idp_slug: "okta-prod""#));
        assert!(html.contains("success: true"));
    }

    #[test]
    fn hosted_auth_templates_apply_ux_improvements() {
        let engine = TemplateEngine::new(None);

        let login_html = engine
            .render(
                "dev",
                "login.html",
                context! { tenant_slug => "dev", tenant_name => "Dev" },
            )
            .unwrap();
        assert!(!login_html.contains("alert("));
        assert!(login_html.contains(r#"id="passkeyError""#));
        assert!(login_html.contains(r#"role="alert""#));

        let mfa_html = engine
            .render(
                "dev",
                "mfa.html",
                context! { tenant_slug => "dev", tenant_name => "Dev", method => "totp" },
            )
            .unwrap();
        assert!(mfa_html.contains(r#"<select id="method" name="method">"#));
        assert!(mfa_html.contains("Authenticator App (TOTP)"));

        let reg_html = engine
            .render(
                "dev",
                "register.html",
                context! {
                    tenant_slug => "dev",
                    tenant_name => "Dev",
                    password_policy => context! {
                        min_length => 8,
                        max_length => 128,
                        require_uppercase => true,
                        require_lowercase => true,
                        require_digit => true,
                        require_special => false,
                        disallow_email_substring => true,
                    },
                },
            )
            .unwrap();
        assert!(!reg_html.contains("First Name (given_name)"));
        assert!(reg_html.contains("First name *"));
        assert!(reg_html.contains("Last name *"));
        assert!(reg_html.contains("Full name (optional)"));
        assert!(reg_html.contains(r#"id="pwSubmitStatus" role="status" aria-live="polite""#));

        let sec_html_not_enrolled = engine
            .render(
                "dev",
                "account_security.html",
                context! { tenant_slug => "dev", tenant_name => "Dev", totp_enrolled => false },
            )
            .unwrap();
        let sec_html_enrolled = engine
            .render(
                "dev",
                "account_security.html",
                context! { tenant_slug => "dev", tenant_name => "Dev", totp_enrolled => true },
            )
            .unwrap();
        let pw_html = engine
            .render(
                "dev",
                "account_password.html",
                context! { tenant_slug => "dev", tenant_name => "Dev" },
            )
            .unwrap();
        assert!(sec_html_not_enrolled.contains(r#"class="rciam-subnav""#));
        assert!(sec_html_not_enrolled.contains("Not enrolled"));
        assert!(sec_html_enrolled.contains("Enrolled"));
        assert!(sec_html_enrolled.contains("Re-enroll Authenticator App (TOTP)"));
        assert!(pw_html.contains(r#"class="rciam-subnav""#));
    }
}
