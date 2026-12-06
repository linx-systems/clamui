use crate::{AppResult, Context};
use secret_service::{blocking::SecretService, EncryptionType};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;

pub const SERVICE_NAME: &str = "clamui";
pub const VIRUSTOTAL_API_KEY: &str = "virustotal_api_key";
pub const PORTMASTER_API_TOKEN: &str = "portmaster_api_token";
const PLAINTEXT_FALLBACK_SETTING: &str = "allow_plaintext_api_key_fallback";

/// The only account names ClamUI stores. Keeping this closed prevents this
/// module from becoming a generic secret exfiltration API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    VirusTotalApiKey,
    PortmasterApiToken,
}

impl Account {
    pub const fn username(self) -> &'static str {
        match self {
            Self::VirusTotalApiKey => VIRUSTOTAL_API_KEY,
            Self::PortmasterApiToken => PORTMASTER_API_TOKEN,
        }
    }

    const fn fallback_setting(self) -> &'static str {
        self.username()
    }

    const fn label(self) -> &'static str {
        match self {
            Self::VirusTotalApiKey => "ClamUI VirusTotal API key",
            Self::PortmasterApiToken => "ClamUI Portmaster API token",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialBackend {
    Keyring,
    PlaintextFallback,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    Configured,
    NotConfigured,
    Locked,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialInfo {
    pub present: bool,
    pub backend: CredentialBackend,
    pub status: CredentialStatus,
    pub masked: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialWrite {
    pub backend: CredentialBackend,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyringFailure {
    Locked,
    Unavailable,
}

/// Uses the existing Python-keyring compatible Secret Service attribute set.
pub fn attributes(account: Account) -> HashMap<&'static str, &'static str> {
    HashMap::from([("service", SERVICE_NAME), ("username", account.username())])
}

pub fn validate_virustotal_api_key(key: &str) -> AppResult<()> {
    if key.is_empty() {
        return Err("API key cannot be empty".into());
    }
    if key.len() != 64 {
        return Err(format!("API key must be 64 characters (got {})", key.len()));
    }
    if !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("API key must contain only hexadecimal characters".into());
    }
    Ok(())
}
pub fn mask_api_key(key: Option<&str>) -> String {
    match key {
        None | Some("") => "Not set".into(),
        Some(key) if key.chars().count() < 8 => "****".into(),
        Some(key) => format!("{}...", key.chars().take(8).collect::<String>()),
    }
}

pub struct CredentialStore {
    ctx: Context,
}

impl CredentialStore {
    pub fn new(ctx: &Context) -> Self {
        Self { ctx: ctx.clone() }
    }

    pub fn get(&self, account: Account) -> AppResult<Option<String>> {
        match keyring_get(&self.ctx, account) {
            Ok(Some(secret)) => Ok(Some(secret)),
            Ok(None) | Err(_) => self.fallback_get(account),
        }
    }

    pub fn status(&self, account: Account) -> AppResult<CredentialInfo> {
        match keyring_get(&self.ctx, account) {
            Ok(Some(secret)) => Ok(CredentialInfo {
                present: true,
                backend: CredentialBackend::Keyring,
                status: CredentialStatus::Configured,
                masked: (account == Account::VirusTotalApiKey).then(|| mask_api_key(Some(&secret))),
            }),
            Ok(None) => self.fallback_status(account, None),
            Err(KeyringFailure::Locked) => {
                self.fallback_status(account, Some(CredentialStatus::Locked))
            }
            Err(KeyringFailure::Unavailable) => {
                self.fallback_status(account, Some(CredentialStatus::Unavailable))
            }
        }
    }

    pub fn set(&self, account: Account, secret: &str) -> AppResult<CredentialWrite> {
        if secret.is_empty() {
            return Err(if account == Account::VirusTotalApiKey {
                "API key cannot be empty".into()
            } else {
                "Token cannot be empty".into()
            });
        }
        if account == Account::VirusTotalApiKey {
            validate_virustotal_api_key(secret)?;
        }

        match keyring_set(&self.ctx, account, secret) {
            Ok(()) => Ok(CredentialWrite {
                backend: CredentialBackend::Keyring,
                warning: None,
            }),
            Err(KeyringFailure::Locked) => Err("System keyring is locked".into()),
            Err(KeyringFailure::Unavailable) if self.plaintext_fallback_allowed()? => {
                self.ctx.update_settings(json!({account.fallback_setting(): secret}))?;
                Ok(CredentialWrite {
                    backend: CredentialBackend::PlaintextFallback,
                    warning: Some(crate::i18n::translate(
                        &self.ctx,
                        // Translators: The em dash separates the fallback state from its security warning.
                        "Stored in settings file (keyring unavailable — less secure)",
                    )),
                })
            }
            Err(KeyringFailure::Unavailable) => Err(
                "System keyring is unavailable. To store this credential without a keyring, enable the plaintext fallback in preferences (less secure).".into(),
            ),
        }
    }
    /// Delete is deliberately best-effort per backing store, but a settings
    /// write error remains visible because a plaintext secret could remain.
    pub fn delete(&self, account: Account) -> AppResult<bool> {
        let keyring_deleted = keyring_delete(&self.ctx, account).unwrap_or(false);
        let fallback_deleted = self.clear_fallback(account)?;
        Ok(keyring_deleted || fallback_deleted)
    }

    fn fallback_get(&self, account: Account) -> AppResult<Option<String>> {
        let settings = self.ctx.settings()?;
        Ok(settings
            .get(account.fallback_setting())
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned))
    }

    fn fallback_status(
        &self,
        account: Account,
        unavailable_status: Option<CredentialStatus>,
    ) -> AppResult<CredentialInfo> {
        let secret = self.fallback_get(account)?;
        let present = secret.is_some();
        Ok(CredentialInfo {
            present,
            backend: if present {
                CredentialBackend::PlaintextFallback
            } else {
                CredentialBackend::None
            },
            status: if present {
                CredentialStatus::Configured
            } else {
                unavailable_status.unwrap_or(CredentialStatus::NotConfigured)
            },
            masked: (account == Account::VirusTotalApiKey && present)
                .then(|| mask_api_key(secret.as_deref())),
        })
    }

    fn plaintext_fallback_allowed(&self) -> AppResult<bool> {
        Ok(self
            .ctx
            .settings()?
            .get(PLAINTEXT_FALLBACK_SETTING)
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn clear_fallback(&self, account: Account) -> AppResult<bool> {
        let existed = self
            .ctx
            .settings()?
            .get(account.fallback_setting())
            .is_some_and(|value| !value.is_null());
        self.ctx
            .update_settings(json!({account.fallback_setting(): Value::Null}))?;
        Ok(existed)
    }
}

/// Records why the Secret Service failed, so "keyring unavailable" has a cause
/// in clamui.log. Only the step and a fixed cause are logged, never free text
/// from the service or zbus, which could carry paths, addresses or tokens.
fn unavailable(ctx: &Context, step: &str, error: &secret_service::Error) -> KeyringFailure {
    log_unavailable(ctx, step, &secret_service_cause(error))
}

fn log_unavailable(ctx: &Context, step: &str, cause: &str) -> KeyringFailure {
    let _ = crate::logs::write_debug(
        ctx,
        "WARNING",
        "clamui-core.credentials",
        &format!("Secret Service {step} failed: {cause}"),
    );
    KeyringFailure::Unavailable
}

fn secret_service_cause(error: &secret_service::Error) -> String {
    use secret_service::Error;
    match error {
        Error::Crypto(reason) => format!("encryption error ({reason})"),
        Error::Zbus(error) => zbus_cause(error),
        Error::ZbusFdo(error) => dbus_error_name(error),
        Error::Zvariant(_) => "D-Bus message encoding error".into(),
        Error::Locked => "collection is locked".into(),
        Error::NoResult => "no matching object".into(),
        Error::Prompt => "authorization prompt dismissed".into(),
        Error::PromptDisconnected => "connection closed during authorization prompt".into(),
        Error::Unavailable => "no Secret Service provider".into(),
        _ => "unknown Secret Service error".into(),
    }
}

fn zbus_cause(error: &zbus5::Error) -> String {
    use zbus5::Error;
    match error {
        Error::Handshake(_) => "D-Bus handshake failed".into(),
        Error::InputOutput(error) | Error::Connection(error, _) => {
            format!("D-Bus I/O error ({:?})", error.kind())
        }
        Error::Address(_) => "invalid D-Bus address".into(),
        Error::MethodError(name, _, _) if is_dbus_name(name.as_str()) => {
            format!("D-Bus error {}", name.as_str())
        }
        Error::MethodError(..) => "D-Bus method error".into(),
        Error::FDO(error) => dbus_error_name(error),
        Error::InterfaceNotFound => "D-Bus interface not found".into(),
        Error::InvalidReply => "invalid D-Bus reply".into(),
        Error::Unsupported => "unsupported D-Bus operation".into(),
        _ => "D-Bus error".into(),
    }
}

fn dbus_error_name(error: &zbus5::fdo::Error) -> String {
    use zbus5::DBusError;
    match error {
        zbus5::fdo::Error::ZBus(error) => zbus_cause(error),
        error => format!("D-Bus error {}", error.name().as_str()),
    }
}

/// D-Bus error names are dotted identifiers; anything else is not logged.
fn is_dbus_name(name: &str) -> bool {
    name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
}

/// Opens a Secret Service session, trying a second time on failure. Every
/// attempt uses a new DH key; secret-service 5 sends keys that start with a
/// zero byte one byte short, which KWallet refuses (about 1 in 256 sessions).
fn connect(ctx: &Context) -> Result<SecretService<'static>, KeyringFailure> {
    retry_once(|| SecretService::connect(EncryptionType::Dh))
        .map_err(|error| unavailable(ctx, "connect", &error))
}

fn retry_once<T, E>(mut attempt: impl FnMut() -> Result<T, E>) -> Result<T, E> {
    attempt().or_else(|_| attempt())
}

fn keyring_get(ctx: &Context, account: Account) -> Result<Option<String>, KeyringFailure> {
    let service = connect(ctx)?;
    let items = service
        .search_items(attributes(account))
        .map_err(|error| unavailable(ctx, "search", &error))?;
    if let Some(item) = items.unlocked.first() {
        let secret = item
            .get_secret()
            .map_err(|error| unavailable(ctx, "read", &error))?;
        return String::from_utf8(secret)
            .map(Some)
            .map_err(|_| log_unavailable(ctx, "read", "stored value is not UTF-8"));
    }
    if !items.locked.is_empty() {
        return Err(KeyringFailure::Locked);
    }
    Ok(None)
}

fn keyring_set(ctx: &Context, account: Account, secret: &str) -> Result<(), KeyringFailure> {
    let service = connect(ctx)?;
    let collection = service
        .get_default_collection()
        .map_err(|error| unavailable(ctx, "default collection", &error))?;
    if collection
        .is_locked()
        .map_err(|error| unavailable(ctx, "lock state", &error))?
    {
        return Err(KeyringFailure::Locked);
    }
    collection
        .create_item(
            account.label(),
            attributes(account),
            secret.as_bytes(),
            true,
            "text/plain",
        )
        .map(|_| ())
        .map_err(|error| unavailable(ctx, "store", &error))
}

fn keyring_delete(ctx: &Context, account: Account) -> Result<bool, KeyringFailure> {
    let service = connect(ctx)?;
    let items = service
        .search_items(attributes(account))
        .map_err(|error| unavailable(ctx, "search", &error))?;
    if !items.locked.is_empty() {
        return Err(KeyringFailure::Locked);
    }
    let mut deleted = false;
    for item in items.unlocked {
        item.delete()
            .map_err(|error| unavailable(ctx, "delete", &error))?;
        deleted = true;
    }
    Ok(deleted)
}

pub fn get_portmaster_token(ctx: &Context) -> AppResult<Option<String>> {
    CredentialStore::new(ctx).get(Account::PortmasterApiToken)
}

pub fn set_portmaster_token(ctx: &Context, token: &str) -> AppResult<CredentialWrite> {
    CredentialStore::new(ctx).set(Account::PortmasterApiToken, token)
}

pub fn delete_portmaster_token(ctx: &Context) -> AppResult<bool> {
    CredentialStore::new(ctx).delete(Account::PortmasterApiToken)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_context(directory: &tempfile::TempDir) -> Context {
        Context::with_paths(crate::common::Paths {
            home: directory.path().to_path_buf(),
            config_dir: directory.path().join("config"),
            data_dir: directory.path().join("data"),
        })
        .expect("context")
    }

    #[test]
    fn keyring_failure_cause_reaches_the_debug_log_without_service_text() {
        let directory = tempfile::tempdir().expect("tempdir");
        let ctx = test_context(&directory);
        let api_key = "a".repeat(64);
        let error = secret_service::Error::Zbus(zbus5::Error::Handshake(format!(
            "Unexpected EOF at /run/flatpak/bus with token relative/secret {api_key}"
        )));

        let failure = unavailable(&ctx, "connect", &error);

        assert_eq!(failure, KeyringFailure::Unavailable);
        let log = std::fs::read_to_string(directory.path().join("data/debug/clamui.log"))
            .expect("debug log");
        assert!(
            log.contains(
                "WARNING - clamui-core.credentials - Secret Service connect failed: D-Bus handshake failed"
            ),
            "{log}"
        );
        for leaked in ["flatpak", "relative/secret", "token", api_key.as_str()] {
            assert!(!log.contains(leaked), "{leaked} leaked: {log}");
        }
    }

    #[test]
    fn typed_dbus_errors_log_only_their_name() {
        let refused = secret_service::Error::Zbus(zbus5::Error::FDO(Box::new(
            zbus5::fdo::Error::InvalidArgs("Client public key size is invalid: secret".into()),
        )));
        assert_eq!(
            secret_service_cause(&refused),
            "D-Bus error org.freedesktop.DBus.Error.InvalidArgs"
        );

        let io = secret_service::Error::Zbus(zbus5::Error::InputOutput(std::sync::Arc::new(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "/home/user/secret"),
        )));
        assert_eq!(
            secret_service_cause(&io),
            "D-Bus I/O error (ConnectionReset)"
        );

        let failure = secret_service::Error::Zbus(zbus5::Error::Failure("token=secret".into()));
        assert_eq!(secret_service_cause(&failure), "D-Bus error");
        assert_eq!(
            secret_service_cause(&secret_service::Error::Crypto("message decryption failed")),
            "encryption error (message decryption failed)"
        );
    }

    #[test]
    fn dbus_names_with_free_text_are_not_logged() {
        assert!(is_dbus_name("org.freedesktop.Secret.Error.IsLocked"));
        assert!(!is_dbus_name("org.example.Error with /home/user"));
    }

    #[test]
    fn a_refused_session_is_tried_once_more() {
        let mut calls = 0;
        let result: Result<u8, &str> = retry_once(|| {
            calls += 1;
            if calls == 1 {
                Err("refused")
            } else {
                Ok(7)
            }
        });
        assert_eq!((result, calls), (Ok(7), 2));

        let mut calls = 0;
        let result: Result<u8, &str> = retry_once(|| {
            calls += 1;
            Err("unavailable")
        });
        assert_eq!((result, calls), (Err("unavailable"), 2));
    }
}
