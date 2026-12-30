use async_trait::async_trait;
use chrono::{DateTime, Utc};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use secrecy::{ExposeSecret, SecretString};

use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::EmailOtpPurpose;
use rciam_domain::ports::mfa::{EmailOtpTemplateContext, EmailSender};

/// Renders a tenant-branded, localized plain-text Email OTP message.
/// Never includes a login link; always states purpose, expiry, and unrequested guidance.
#[must_use]
pub fn render_email_otp_message(ctx: &EmailOtpTemplateContext) -> (String, String) {
    let locale = ctx
        .locale
        .as_deref()
        .unwrap_or("en")
        .split(['-', '_'])
        .next()
        .unwrap_or("en")
        .to_ascii_lowercase();
    let tenant = &ctx.tenant_name;
    let code = &ctx.code;
    let mins = ctx.expires_in_minutes;

    match (locale.as_str(), ctx.purpose) {
        ("es", EmailOtpPurpose::EmailVerification) => (
            format!("{tenant}: Verifica tu correo electrónico"),
            format!(
                "Tu código de verificación de correo para {tenant} es: {code}\n\n\
                 Este código caduca en {mins} minutos.\n\
                 Si no solicitaste este código, puedes ignorar este mensaje con seguridad.\n"
            ),
        ),
        ("es", EmailOtpPurpose::EmailChange) => (
            format!("{tenant}: Confirma tu nuevo correo electrónico"),
            format!(
                "Tu código para confirmar el cambio de correo en {tenant} es: {code}\n\n\
                 Este código caduca en {mins} minutos.\n\
                 Si no solicitaste este cambio, protege tu cuenta inmediatamente.\n"
            ),
        ),
        ("es", EmailOtpPurpose::Recovery) => (
            format!("{tenant}: Código de recuperación de cuenta"),
            format!(
                "Tu código de recuperación de cuenta para {tenant} es: {code}\n\n\
                 Este código caduca en {mins} minutos.\n\
                 Si no solicitaste la recuperación de tu cuenta, ignora este mensaje y revisa la seguridad de tu cuenta.\n"
            ),
        ),
        ("es", _) => (
            format!("{tenant}: Tu código de acceso de un solo uso"),
            format!(
                "Tu código de un solo uso para {tenant} es: {code}\n\n\
                 Nota de seguridad: el código por correo electrónico es de menor garantía y no es resistente al phishing.\n\
                 Este código caduca en {mins} minutos.\n\
                 Si no solicitaste este código, ignora este mensaje.\n"
            ),
        ),
        ("fr", EmailOtpPurpose::EmailVerification) => (
            format!("{tenant} : Vérifiez votre adresse e-mail"),
            format!(
                "Votre code de vérification d'adresse e-mail pour {tenant} est : {code}\n\n\
                 Ce code expire dans {mins} minutes.\n\
                 Si vous n'êtes pas à l'origine de cette demande, vous pouvez ignorer cet e-mail.\n"
            ),
        ),
        ("fr", EmailOtpPurpose::EmailChange) => (
            format!("{tenant} : Confirmez votre nouvelle adresse e-mail"),
            format!(
                "Votre code pour confirmer le changement d'e-mail sur {tenant} est : {code}\n\n\
                 Ce code expire dans {mins} minutes.\n\
                 Si vous n'avez pas demandé ce changement, sécurisez votre compte immédiatement.\n"
            ),
        ),
        ("fr", EmailOtpPurpose::Recovery) => (
            format!("{tenant} : Code de récupération de compte"),
            format!(
                "Votre code de récupération de compte pour {tenant} est : {code}\n\n\
                 Ce code expire dans {mins} minutes.\n\
                 Si vous n'avez pas demandé la récupération de votre compte, ignorez cet e-mail et vérifiez la sécurité de votre compte.\n"
            ),
        ),
        ("fr", _) => (
            format!("{tenant} : Votre code à usage unique"),
            format!(
                "Votre code à usage unique pour {tenant} est : {code}\n\n\
                 Note de sécurité : le code par e-mail offre un niveau d'assurance inférieur et ne résiste pas au phishing.\n\
                 Ce code expire dans {mins} minutes.\n\
                 Si vous n'avez pas demandé ce code, ignorez cet e-mail.\n"
            ),
        ),
        (_, EmailOtpPurpose::EmailVerification) => (
            format!("{tenant}: Verify your email address"),
            format!(
                "Your email verification code for {tenant} is: {code}\n\n\
                 This code expires in {mins} minutes.\n\
                 If you did not request this verification, you can safely ignore this email.\n"
            ),
        ),
        (_, EmailOtpPurpose::EmailChange) => (
            format!("{tenant}: Confirm your new email address"),
            format!(
                "Your code to confirm your new email address for {tenant} is: {code}\n\n\
                 This code expires in {mins} minutes.\n\
                 If you did not request this change, please secure your account and notify support immediately.\n"
            ),
        ),
        (_, EmailOtpPurpose::Recovery) => (
            format!("{tenant}: Account recovery code"),
            format!(
                "Your account recovery code for {tenant} is: {code}\n\n\
                 This code expires in {mins} minutes.\n\
                 If you did not request account recovery, ignore this email and review your account security.\n"
            ),
        ),
        (_, EmailOtpPurpose::LoginOtp) => (
            format!("{tenant}: Your one-time sign-in code"),
            format!(
                "Your one-time sign-in code for {tenant} is: {code}\n\n\
                 Security notice: Email OTP provides lower assurance and is not phishing-resistant.\n\
                 This code expires in {mins} minutes.\n\
                 If you did not request this code, you can safely ignore this email.\n"
            ),
        ),
    }
}
fn mask_email_for_log(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let prefix: String = local.chars().take(1).collect();
            format!("{prefix}***@{domain}")
        }
        None => "***".to_owned(),
    }
}

use rciam_domain::values::web::EmailAddress;

/// TLS mode for outbound SMTP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmtpTlsMode {
    /// Plaintext SMTP (suitable for local development / Mailpit on port 1025).
    #[default]
    None,
    /// Opportunistic/required STARTTLS upgrade (typically port 587).
    StartTls,
    /// Implicit TLS / SMTPS (typically port 465).
    Tls,
}

/// Configuration for [`SmtpEmailSender`].
#[derive(Debug, Clone)]
pub struct SmtpEmailConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub from_address: String,
    pub from_name: String,
    pub tls: SmtpTlsMode,
}

/// Outbound [`EmailSender`] adapter backed by `lettre` async SMTP transport.
#[derive(Clone)]
pub struct SmtpEmailSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpEmailSender {
    /// Constructs a new [`SmtpEmailSender`] from the given SMTP configuration.
    pub fn new(config: SmtpEmailConfig) -> Result<Self, DomainError> {
        let from_addr: Address = config
            .from_address
            .parse()
            .map_err(|e| DomainError::Internal(format!("invalid SMTP from_address: {e}")))?;
        let from_name = (!config.from_name.trim().is_empty()).then_some(config.from_name);
        let from = Mailbox::new(from_name, from_addr);

        let mut builder = match config.tls {
            SmtpTlsMode::None => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
                    .port(config.port)
            }
            SmtpTlsMode::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
                    .map_err(|e| {
                        DomainError::Internal(format!("invalid SMTP STARTTLS relay: {e}"))
                    })?
                    .port(config.port)
            }
            SmtpTlsMode::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
                .map_err(|e| DomainError::Internal(format!("invalid SMTP TLS relay: {e}")))?
                .port(config.port),
        };

        if let (Some(username), Some(password)) = (config.username, config.password)
            && !username.is_empty()
        {
            builder = builder.credentials(Credentials::new(
                username,
                password.expose_secret().to_owned(),
            ));
        }

        Ok(Self {
            transport: builder.build(),
            from,
        })
    }

    async fn send_plain_text(
        &self,
        to: &EmailAddress,
        subject: String,
        body: String,
    ) -> Result<(), DomainError> {
        let to_mailbox: Mailbox = to
            .as_str()
            .parse()
            .map_err(|e| DomainError::Internal(format!("invalid recipient email: {e}")))?;

        let message = Message::builder()
            .from(self.from.clone())
            .to(to_mailbox)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|e| DomainError::Internal(format!("failed to build email message: {e}")))?;

        self.transport
            .send(message)
            .await
            .map_err(|e| DomainError::Internal(format!("failed to send email via SMTP: {e}")))?;

        Ok(())
    }
}

#[async_trait]
impl EmailSender for SmtpEmailSender {
    async fn send_otp(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        code: &str,
    ) -> Result<(), DomainError> {
        let ctx = EmailOtpTemplateContext {
            tenant_name: tenant_name.to_owned(),
            purpose: EmailOtpPurpose::LoginOtp,
            code: code.to_owned(),
            expires_in_minutes: 5,
            locale: None,
        };
        self.send_email_otp_templated(to, &ctx).await
    }

    async fn send_email_otp_templated(
        &self,
        to: &EmailAddress,
        ctx: &EmailOtpTemplateContext,
    ) -> Result<(), DomainError> {
        let (subject, body) = render_email_otp_message(ctx);
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient_redacted = %mask_email_for_log(to.as_str()),
            tenant = %ctx.tenant_name,
            purpose = ctx.purpose.as_str(),
            "dispatched Email OTP via SMTP"
        );
        Ok(())
    }

    async fn send_security_notice(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), DomainError> {
        self.send_plain_text(to, subject.to_owned(), body.to_owned())
            .await?;
        tracing::info!(
            recipient_redacted = %mask_email_for_log(to.as_str()),
            tenant = tenant_name,
            "dispatched security notification email via SMTP"
        );
        Ok(())
    }

    async fn send_verification_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        verify_url: &str,
        _token: &str,
    ) -> Result<(), DomainError> {
        let subject = format!("{tenant_name}: Verify your email address");
        let body = format!(
            "Welcome to {tenant_name}!\n\n\
             Please verify your email address by opening the following link:\n\n\
             {verify_url}\n\n\
             If you did not create an account, you can safely ignore this email.\n"
        );
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            "dispatched email verification link via SMTP"
        );
        Ok(())
    }

    async fn send_client_secret_rotation_warning(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        client_id: &str,
        client_name: &str,
        rotation_due_at: DateTime<Utc>,
        policy: &str,
    ) -> Result<(), DomainError> {
        let subject = format!(
            "{tenant_name}: Upcoming client secret rotation for {client_name} ({client_id})"
        );
        let body = format!(
            "Hello,\n\n\
             This is a reminder that the client_secret for OAuth client '{client_name}' \
             (client_id: {client_id}) in tenant '{tenant_name}' is scheduled to rotate \
             automatically in 7 days or less.\n\n\
             Scheduled rotation time: {}\n\
             Rotation policy: {policy}\n\n\
             Please ensure your webhook handler or deployment pipeline is ready to receive \
             and apply the new client secret when rotation occurs.\n",
            rotation_due_at.to_rfc3339()
        );
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            client_id = client_id,
            "dispatched client_secret rotation warning email via SMTP"
        );
        Ok(())
    }

    async fn send_client_secret_rotated(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        client_id: &str,
        client_name: &str,
        rotated_at: DateTime<Utc>,
        next_rotation_at: Option<DateTime<Utc>>,
        policy: &str,
        trigger: &str,
    ) -> Result<(), DomainError> {
        let subject =
            format!("{tenant_name}: Client secret rotated for {client_name} ({client_id})");
        let next_line = next_rotation_at
            .map(|dt| format!("Next scheduled rotation: {}\n", dt.to_rfc3339()))
            .unwrap_or_else(|| "Next scheduled rotation: manual\n".into());
        let body = format!(
            "Hello,\n\n\
             The client_secret for OAuth client '{client_name}' (client_id: {client_id}) \
             in tenant '{tenant_name}' has been rotated.\n\n\
             Rotated at: {}\n\
             Trigger: {trigger}\n\
             Rotation policy: {policy}\n\
             {next_line}\n\
             For security reasons, the new secret is not included in this email. \
             Retrieve it via your registered rotation webhook or rotate it through the admin API.\n",
            rotated_at.to_rfc3339()
        );
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            client_id = client_id,
            "dispatched client_secret rotated notification email via SMTP"
        );
        Ok(())
    }

    async fn send_password_reset_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        reset_url: &str,
        expires_in_minutes: i64,
    ) -> Result<(), DomainError> {
        let subject = format!("Reset your {tenant_name} password");
        let body = format!(
            "Hello,\n\n\
             A password reset was requested for your {tenant_name} account.\n\n\
             Use the link below within {expires_in_minutes} minutes to set a new password:\n\
             {reset_url}\n\n\
             If you did not request this, you can safely ignore this email.\n"
        );
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            "dispatched password reset email via SMTP"
        );
        Ok(())
    }

    async fn send_username_reminder_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        username: &str,
    ) -> Result<(), DomainError> {
        let subject = format!("Your {tenant_name} username reminder");
        let body = format!(
            "Hello,\n\n\
             Here is your login identifier for {tenant_name}:\n\n\
               Username: {username}\n\
               Email: {to}\n\n\
             If you did not request this reminder, you can safely ignore this email.\n"
        );
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            "dispatched username reminder email via SMTP"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_smtp_sender_for_mailpit_plaintext() {
        let sender = SmtpEmailSender::new(SmtpEmailConfig {
            host: "mailpit".into(),
            port: 1025,
            username: None,
            password: None,
            from_address: "noreply@rciam.local".into(),
            from_name: "rCIAM".into(),
            tls: SmtpTlsMode::None,
        });
        assert!(sender.is_ok());
    }

    #[test]
    fn rejects_invalid_from_address() {
        let result = SmtpEmailSender::new(SmtpEmailConfig {
            host: "mailpit".into(),
            port: 1025,
            username: None,
            password: None,
            from_address: "not-an-email".into(),
            from_name: String::new(),
            tls: SmtpTlsMode::None,
        });
        assert!(result.is_err());
    }
}
