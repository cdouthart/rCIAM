use std::fs;
use std::io::{self, Read, Write};

use rciam_client::ClientError;
use serde_json::Value;

/// Stable exit codes for agentic/scripted callers.
pub mod exit_code {
    pub const OK: u8 = 0;
    pub const API_ERROR: u8 = 1;
    pub const USAGE_ERROR: u8 = 2;
    pub const AUTH_ERROR: u8 = 3;
    pub const NOT_FOUND: u8 = 4;
}

/// Structured CLI error carrying a deterministic exit code.
#[derive(Debug)]
pub struct CliError {
    pub code: u8,
    pub message: String,
}

impl CliError {
    pub fn api(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::API_ERROR,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::USAGE_ERROR,
            message: message.into(),
        }
    }

    pub fn auth(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::AUTH_ERROR,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::NOT_FOUND,
            message: message.into(),
        }
    }
}

impl From<ClientError> for CliError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Http { status, body } if status == 401 || status == 403 => {
                Self::auth(format!("rCIAM returned HTTP {status}: {body}"))
            }
            ClientError::Http { status, body } if status == 404 => {
                Self::not_found(format!("rCIAM returned HTTP {status}: {body}"))
            }
            ClientError::Http { status, body } => {
                Self::api(format!("rCIAM returned HTTP {status}: {body}"))
            }
            ClientError::Validation(msg) => Self::usage(msg),
            ClientError::Transport(msg) => Self::api(format!("request to rCIAM failed: {msg}")),
            ClientError::Parse(msg) => {
                Self::api(format!("failed to parse rCIAM JSON response: {msg}"))
            }
        }
    }
}

/// Reads raw bytes from a file path, or from stdin when `path == "-"`.
pub fn read_input_bytes(path: &str) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| CliError::usage(format!("failed to read stdin: {e}")))?;
        Ok(buf)
    } else {
        fs::read(path)
            .map_err(|e| CliError::usage(format!("failed to read input file '{path}': {e}")))
    }
}

/// Reads and parses a JSON payload from a file path or stdin (`"-"`).
pub fn read_json_input(path: &str) -> Result<Value, CliError> {
    let bytes = read_input_bytes(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| CliError::usage(format!("invalid JSON input from '{path}': {e}")))
}

/// Formats a [`Value`] as either compact or pretty JSON.
pub fn format_json(value: &Value, compact: bool) -> Result<String, CliError> {
    let result = if compact {
        serde_json::to_string(value)
    } else {
        serde_json::to_string_pretty(value)
    };
    result.map_err(|e| CliError::api(format!("failed to serialize output JSON: {e}")))
}

/// Writes a single line to stdout, exiting cleanly without panicking on `BrokenPipe`.
pub fn write_stdout_line(text: &str) -> Result<(), CliError> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if let Err(e) = writeln!(handle, "{text}") {
        if e.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(CliError::api(format!("failed to write to stdout: {e}")));
    }
    Ok(())
}

/// Prints a JSON value to stdout in pretty or compact form.
pub fn print_json(value: &Value, compact: bool) -> Result<(), CliError> {
    let text = format_json(value, compact)?;
    write_stdout_line(&text)
}

/// Requires explicit `--yes` confirmation for destructive mutations.
pub fn require_yes(yes: bool, action: &str) -> Result<(), CliError> {
    if yes {
        Ok(())
    } else {
        Err(CliError::usage(format!(
            "refusing to {action} without --yes (pass --dry-run to preview the request)"
        )))
    }
}
