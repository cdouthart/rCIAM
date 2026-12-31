# 7. Branding & Theme Customization

Navigate to **Customization → Branding & Theme** to customize the tenant's hosted login, registration, consent, and account screens.

![Branding and Theme Light Centered](assets/07-branding-light-centered.png)

## Workspace Controls

The left column organizes customization into three cards:

1. **Brand Identity**:
   - **Display Name**, **Tagline**, **Logo URL**, **Logo Alt Text**, **Favicon URL**, and **Footer Text**.
   - **Support URL**, **Privacy Policy URL**, and **Terms of Service URL**.
2. **Theme & Layout**:
   - **Theme Preset**: `Modern`, `Minimal`, or `Corporate`.
   - **Color Mode**: `Auto (System Preference)`, `Light`, or `Dark`.
   - **Auth Layout**: `Centered Card` or `Split Screen`.
   - **Border Radius**: `Sharp`, `Rounded`, or `Pill`.
   - **Font Family**: `System UI`, `Sans-Serif`, `Serif`, or `Monospace`.
3. **Color Tokens**:
   - Override **Primary Color**, **Accent Color**, **Background Color**, **Surface Color**, and **Text Color** using the color picker or CSS hex input (`#RGB`, `#RRGGBB`, `#RRGGBBAA`). Preset defaults match the actual hosted login templates (`templates.rs`).
   - A live **WCAG contrast ratio readout** beneath the tokens evaluates **Button** (`#fff` on Primary) and **Body** (Text on Surface) contrast grades (`AAA`, `AA`, `AA Large`, or `Low`).
   - Use **Reset** on an individual token or **Clear All Overrides** to revert to preset defaults.

---

## Live Sign-In Preview

The right column renders an interactive **Live Sign-In Preview** that updates immediately as you edit fields, presets, or colors. When **Color Mode** is set to `Auto`, use the **Light / Dark** toggle in the preview header to simulate system preferences:

![Branding and Theme Dark Split Screen Preview](assets/07-branding-dark-split.png)

Click **Save Branding & Theme** (or use the sticky unsaved-changes bar that appears on edit) to persist changes, or **Reset to Defaults** to restore the default theme.

---

## Per-Organization Branding Overrides

For B2B multi-organization tenants, each organization can optionally define a partial branding override under **Directory → Organizations** (**New / Edit Organization → Branding Override**):
- Supported override fields: **Display Name**, **Logo URL**, **Tagline**, **Primary Color**, **Accent Color**, **Color Mode**, and **Auth Layout**.
- Any blank field automatically inherits the tenant's base branding from this page.
- Overrides apply dynamically on hosted login and consent screens whenever an authorization flow carries an active organization (via `?organization=<slug>`, PAR, or Email-Domain HRD).

See [Organizations & Email-Domain HRD](11-organizations-and-hrd.md) for configuration steps.
