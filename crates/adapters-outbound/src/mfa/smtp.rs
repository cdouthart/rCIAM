use async_trait::async_trait;
use chrono::{DateTime, Utc};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use secrecy::{ExposeSecret, SecretString};

use rciam_domain::error::DomainError;
use rciam_domain::ports::mfa::EmailSender;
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
        let subject = format!("{tenant_name}: Your verification code");
        let body = format!(
            "Your {tenant_name} verification code is: {code}\n\n\
             This code expires in 10 minutes. If you did not request this code, you can safely ignore this email.\n"
        );
        self.send_plain_text(to, subject, body).await?;
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            "dispatched Email OTP via SMTP"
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
