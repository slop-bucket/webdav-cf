use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Password verification strategy loaded from Worker secrets.
#[derive(Debug, Clone)]
pub enum PasswordVerifier {
    /// Plaintext password secret (`WEBDAV_PASSWORD`), compared via SHA-256 + constant-time eq.
    Plain(String),
    /// Salted SHA-256 hash (`WEBDAV_PASSWORD_HASH` in format `sha256:<salt_hex>:<hash_hex>`).
    SaltedSha256 { salt: Vec<u8>, digest: [u8; 32] },
}

/// Authentication configuration for HTTP Basic Auth.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    username: String,
    verifier: PasswordVerifier,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthConfigError {
    MissingUsername,
    MissingPassword,
    InvalidPasswordHash,
}

impl AuthConfig {
    /// Constructs `AuthConfig` from secret values. Fails closed if username or password is missing/invalid.
    pub fn from_parts(
        username: Option<&str>,
        password: Option<&str>,
        password_hash: Option<&str>,
    ) -> Result<Self, AuthConfigError> {
        let username = username
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .ok_or(AuthConfigError::MissingUsername)?
            .to_string();

        let verifier =
            if let Some(hash_str) = password_hash.map(str::trim).filter(|s| !s.is_empty()) {
                parse_salted_sha256(hash_str)?
            } else if let Some(pass) = password.filter(|p| !p.is_empty()) {
                PasswordVerifier::Plain(pass.to_string())
            } else {
                return Err(AuthConfigError::MissingPassword);
            };

        Ok(Self { username, verifier })
    }
}

fn parse_salted_sha256(s: &str) -> Result<PasswordVerifier, AuthConfigError> {
    let mut parts = s.split(':');
    let scheme = parts.next().ok_or(AuthConfigError::InvalidPasswordHash)?;
    let salt_hex = parts.next().ok_or(AuthConfigError::InvalidPasswordHash)?;
    let hash_hex = parts.next().ok_or(AuthConfigError::InvalidPasswordHash)?;
    if parts.next().is_some() || scheme != "sha256" || salt_hex.is_empty() {
        return Err(AuthConfigError::InvalidPasswordHash);
    }

    let salt = decode_hex(salt_hex).ok_or(AuthConfigError::InvalidPasswordHash)?;
    let hash_bytes = decode_hex(hash_hex).ok_or(AuthConfigError::InvalidPasswordHash)?;
    let digest: [u8; 32] = hash_bytes
        .try_into()
        .map_err(|_| AuthConfigError::InvalidPasswordHash)?;

    Ok(PasswordVerifier::SaltedSha256 { salt, digest })
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk).ok()?;
        let byte = u8::from_str_radix(s, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// Verifies an `Authorization: Basic ...` header in constant time.
/// Both username and password are always checked without short-circuiting.
pub fn verify_basic_auth(auth_header: Option<&str>, config: &AuthConfig) -> bool {
    let Some(header) = auth_header else {
        return false;
    };

    let Some(encoded) = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))
    else {
        return false;
    };

    let Ok(decoded_bytes) = STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
        return false;
    };
    let Some((provided_user, provided_pass)) = decoded.split_once(':') else {
        return false;
    };

    // Hash both usernames to fixed 32-byte digests to avoid leaking length via timing.
    let provided_user_hash = Sha256::digest(provided_user.as_bytes());
    let expected_user_hash = Sha256::digest(config.username.as_bytes());
    let user_ok = provided_user_hash.ct_eq(&expected_user_hash);

    let pass_ok = match &config.verifier {
        PasswordVerifier::Plain(expected_pass) => {
            let provided_pass_hash = Sha256::digest(provided_pass.as_bytes());
            let expected_pass_hash = Sha256::digest(expected_pass.as_bytes());
            provided_pass_hash.ct_eq(&expected_pass_hash)
        }
        PasswordVerifier::SaltedSha256 { salt, digest } => {
            let mut hasher = Sha256::new();
            hasher.update(salt);
            hasher.update(provided_pass.as_bytes());
            let computed = hasher.finalize();
            computed.ct_eq(digest)
        }
    };

    bool::from(user_ok & pass_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_header(user: &str, pass: &str) -> String {
        let encoded = STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {encoded}")
    }

    #[test]
    fn config_requires_username_and_password() {
        assert_eq!(
            AuthConfig::from_parts(None, Some("pass"), None).unwrap_err(),
            AuthConfigError::MissingUsername
        );
        assert_eq!(
            AuthConfig::from_parts(Some("  "), Some("pass"), None).unwrap_err(),
            AuthConfigError::MissingUsername
        );
        assert_eq!(
            AuthConfig::from_parts(Some("user"), None, None).unwrap_err(),
            AuthConfigError::MissingPassword
        );
        assert_eq!(
            AuthConfig::from_parts(Some("user"), Some(""), None).unwrap_err(),
            AuthConfigError::MissingPassword
        );
    }

    #[test]
    fn plain_basic_auth_verification() {
        let cfg = AuthConfig::from_parts(Some("keepass"), Some("s3cr3t"), None).unwrap();
        assert!(verify_basic_auth(
            Some(&basic_header("keepass", "s3cr3t")),
            &cfg
        ));
        assert!(!verify_basic_auth(
            Some(&basic_header("keepass", "wrong")),
            &cfg
        ));
        assert!(!verify_basic_auth(
            Some(&basic_header("other", "s3cr3t")),
            &cfg
        ));
        assert!(!verify_basic_auth(None, &cfg));
        assert!(!verify_basic_auth(Some("Bearer token"), &cfg));
        assert!(!verify_basic_auth(Some("Basic !!!"), &cfg));
    }

    #[test]
    fn salted_sha256_verification() {
        // salt = "mysalt" (6d7973616c74), pass = "hunter2"
        let mut hasher = Sha256::new();
        hasher.update(b"mysalthunter2");
        let digest = hasher.finalize();
        let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let hash_spec = format!("sha256:6d7973616c74:{digest_hex}");

        let cfg = AuthConfig::from_parts(Some("alice"), None, Some(&hash_spec)).unwrap();
        assert!(verify_basic_auth(
            Some(&basic_header("alice", "hunter2")),
            &cfg
        ));
        assert!(!verify_basic_auth(
            Some(&basic_header("alice", "hunter3")),
            &cfg
        ));
    }

    #[test]
    fn invalid_hash_format_rejected() {
        assert_eq!(
            AuthConfig::from_parts(Some("alice"), None, Some("md5:aa:bb")).unwrap_err(),
            AuthConfigError::InvalidPasswordHash
        );
        assert_eq!(
            AuthConfig::from_parts(Some("alice"), None, Some("sha256::abcd")).unwrap_err(),
            AuthConfigError::InvalidPasswordHash
        );
        assert_eq!(
            AuthConfig::from_parts(Some("alice"), None, Some("sha256:aa:nothex")).unwrap_err(),
            AuthConfigError::InvalidPasswordHash
        );
    }
}
