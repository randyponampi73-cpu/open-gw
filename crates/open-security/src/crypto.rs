use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::SecurityError;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Single 256-bit AES-GCM master key identified by `key_id` for rotation support (PRD Section 7.1).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    #[zeroize(skip)]
    key_id: String,
    bytes: [u8; KEY_LEN],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("key_id", &self.key_id)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl MasterKey {
    /// Generates a fresh 256-bit master key from the OS CSPRNG.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, SecurityError> {
        let key_id = normalize_key_id(key_id.into())?;
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|err| SecurityError::Random(err.to_string()))?;
        Ok(Self { key_id, bytes })
    }

    /// Parses a master key from `<key_id>:<base64_or_hex>` or bare `<base64_or_hex>` (defaults `key_id` to `v1`).
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::InvalidMasterKey(
                "master key string is empty".to_owned(),
            ));
        }

        let (key_id, encoded) = match trimmed.split_once(':') {
            Some((id, rest)) => (normalize_key_id(id.to_owned())?, rest.trim()),
            None => ("v1".to_owned(), trimmed),
        };

        let decoded = decode_key_material(encoded)?;
        if decoded.len() != KEY_LEN {
            return Err(SecurityError::InvalidMasterKey(format!(
                "expected 32-byte (256-bit) key, got {} bytes",
                decoded.len()
            )));
        }

        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&decoded);
        Ok(Self { key_id, bytes })
    }

    /// Encodes the key as `<key_id>:<base64>` for storing in a `0600` key file.
    #[must_use]
    pub fn to_file_line(&self) -> String {
        format!("{}:{}", self.key_id, BASE64_STD.encode(self.bytes))
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

/// Encrypted secret envelope persisted in SQLite alongside `key_id` (PRD Section 7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSecret {
    pub key_id: String,
    /// Format: `[12-byte random nonce || AES-256-GCM ciphertext + 16-byte tag]`.
    pub ciphertext: Vec<u8>,
}

/// Origin from which a [`KeyRing`] was loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MasterKeySource {
    Env,
    File(std::path::PathBuf),
    InMemory,
}

/// Collection of versioned [`MasterKey`]s with one active encryption key and optional retired keys
/// retained for decrypting pre-rotation ciphertexts.
#[derive(Clone)]
pub struct KeyRing {
    active_key_id: String,
    keys: BTreeMap<String, MasterKey>,
    source: MasterKeySource,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        f.debug_struct("KeyRing")
            .field("active_key_id", &self.active_key_id)
            .field("key_ids", &key_ids)
            .field("source", &self.source)
            .finish()
    }
}

impl KeyRing {
    /// Builds a keyring from a single active key (used in tests or initial setup).
    #[must_use]
    pub fn from_single(key: MasterKey, source: MasterKeySource) -> Self {
        let active_key_id = key.key_id().to_owned();
        let mut keys = BTreeMap::new();
        keys.insert(active_key_id.clone(), key);
        Self {
            active_key_id,
            keys,
            source,
        }
    }

    /// Loads a keyring following PRD Section 7.1 priority:
    /// 1. Environment variable `OPEN_MASTER_KEY` (supports comma-separated keys; first key is active).
    /// 2. Key file at `key_file_path` (one `<key_id>:<base64>` per line; first non-comment line is active).
    ///    On Unix, strictly enforces `0600` (rejects any group/world permission bits `0o077`).
    pub fn load(env_value: Option<&str>, key_file_path: &Path) -> Result<Self, SecurityError> {
        if let Some(raw_env) = env_value.map(str::trim).filter(|s| !s.is_empty()) {
            let entries: Vec<&str> = raw_env
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            return Self::from_encoded_entries(&entries, MasterKeySource::Env);
        }

        if !key_file_path.exists() {
            return Err(SecurityError::MasterKeyMissing {
                expected_path: key_file_path.to_path_buf(),
            });
        }

        check_key_file_permissions(key_file_path)?;

        let content =
            std::fs::read_to_string(key_file_path).map_err(|source| SecurityError::KeyFileIo {
                path: key_file_path.to_path_buf(),
                source,
            })?;

        let entries: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();

        Self::from_encoded_entries(&entries, MasterKeySource::File(key_file_path.to_path_buf()))
    }

    fn from_encoded_entries(
        entries: &[&str],
        source: MasterKeySource,
    ) -> Result<Self, SecurityError> {
        if entries.is_empty() {
            return Err(SecurityError::InvalidMasterKey(
                "master key source contains no keys".to_owned(),
            ));
        }

        let mut keys = BTreeMap::new();
        let mut active_key_id = None;

        for entry in entries {
            let key = MasterKey::parse(entry)?;
            if active_key_id.is_none() {
                active_key_id = Some(key.key_id().to_owned());
            }
            if keys.insert(key.key_id().to_owned(), key).is_some() {
                return Err(SecurityError::InvalidMasterKey(
                    "duplicate key_id found in master key configuration".to_owned(),
                ));
            }
        }

        let active_key_id = active_key_id.ok_or_else(|| {
            SecurityError::InvalidMasterKey("missing active master key".to_owned())
        })?;

        Ok(Self {
            active_key_id,
            keys,
            source,
        })
    }

    #[must_use]
    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    #[must_use]
    pub fn source(&self) -> &MasterKeySource {
        &self.source
    }

    /// Returns a new keyring with `new_key` promoted to active while retaining existing keys
    /// so in-flight re-encryption can decrypt older `key_id` records.
    pub fn with_rotated_active(&self, new_key: MasterKey) -> Result<Self, SecurityError> {
        if self.keys.contains_key(new_key.key_id()) {
            return Err(SecurityError::InvalidMasterKey(format!(
                "key_id '{}' already exists in keyring; choose a new key_id",
                new_key.key_id()
            )));
        }
        let mut next = self.clone();
        let new_id = new_key.key_id().to_owned();
        next.keys.insert(new_id.clone(), new_key);
        next.active_key_id = new_id;
        Ok(next)
    }

    /// Returns file lines with the active key first followed by retained keys.
    #[must_use]
    pub fn to_file_contents(&self) -> String {
        let mut lines = Vec::with_capacity(self.keys.len() + 2);
        lines.push("# OPEN master key file (chmod 600). First key is active.".to_owned());
        if let Some(active) = self.keys.get(&self.active_key_id) {
            lines.push(active.to_file_line());
        }
        for (id, key) in &self.keys {
            if id != &self.active_key_id {
                lines.push(key.to_file_line());
            }
        }
        lines.join("\n") + "\n"
    }

    /// Encrypts `plaintext` with AES-256-GCM using the active master key, a fresh 96-bit CSPRNG nonce,
    /// and caller-supplied Associated Authenticated Data (`aad`) binding the secret to its context.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<EncryptedSecret, SecurityError> {
        let key =
            self.keys
                .get(&self.active_key_id)
                .ok_or_else(|| SecurityError::UnknownKeyId {
                    key_id: self.active_key_id.clone(),
                })?;

        let cipher = Aes256Gcm::new((&key.bytes).into());
        let nonce = Nonce::generate();
        let encrypted = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| SecurityError::EncryptionFailed)?;

        let mut blob = Vec::with_capacity(NONCE_LEN + encrypted.len());
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(&encrypted);

        Ok(EncryptedSecret {
            key_id: self.active_key_id.clone(),
            ciphertext: blob,
        })
    }

    /// Decrypts an [`EncryptedSecret`] using the key referenced by `encrypted.key_id` and verifies `aad`.
    pub fn decrypt(
        &self,
        aad: &[u8],
        encrypted: &EncryptedSecret,
    ) -> Result<Vec<u8>, SecurityError> {
        let key = self
            .keys
            .get(&encrypted.key_id)
            .ok_or_else(|| SecurityError::UnknownKeyId {
                key_id: encrypted.key_id.clone(),
            })?;

        if encrypted.ciphertext.len() < NONCE_LEN + 16 {
            return Err(SecurityError::DecryptionFailed);
        }

        let (nonce_bytes, ct) = encrypted.ciphertext.split_at(NONCE_LEN);
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| SecurityError::DecryptionFailed)?;
        let nonce = Nonce::from(nonce_arr);
        let cipher = Aes256Gcm::new((&key.bytes).into());

        cipher
            .decrypt(&nonce, Payload { msg: ct, aad })
            .map_err(|_| SecurityError::DecryptionFailed)
    }

    /// Decrypts with the record's original `key_id` and re-encrypts under the current active key.
    pub fn reencrypt(
        &self,
        aad: &[u8],
        encrypted: &EncryptedSecret,
    ) -> Result<EncryptedSecret, SecurityError> {
        let mut plaintext = self.decrypt(aad, encrypted)?;
        let result = self.encrypt(aad, &plaintext);
        plaintext.zeroize();
        result
    }
}

/// Checks Unix permissions on a master key file, rejecting any group or world bits (`0o077`).
pub fn check_key_file_permissions(path: &Path) -> Result<(), SecurityError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|source| SecurityError::KeyFileIo {
            path: path.to_path_buf(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(SecurityError::InsecureKeyFilePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Generates a new master key file with `0600` permissions on Unix (fails if file already exists).
pub fn generate_master_key_file(path: &Path) -> Result<KeyRing, SecurityError> {
    let key = MasterKey::generate("v1")?;
    let ring = KeyRing::from_single(key, MasterKeySource::File(path.to_path_buf()));
    write_key_ring_file(path, &ring, false)?;
    Ok(ring)
}

/// Writes a [`KeyRing`] to `path` with strict `0600` permissions on Unix using atomic replacement.
pub fn write_key_ring_file(
    path: &Path,
    ring: &KeyRing,
    overwrite: bool,
) -> Result<(), SecurityError> {
    if !overwrite && path.exists() {
        return Err(SecurityError::KeyFileIo {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "master key file already exists",
            ),
        });
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| SecurityError::KeyFileIo {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let tmp_path = path.with_extension(format!("key.tmp.{}", std::process::id()));
    let mut contents = ring.to_file_contents();

    let write_result = (|| -> Result<(), std::io::Error> {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp_path, contents.as_bytes())?;
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    contents.zeroize();

    if let Err(source) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(SecurityError::KeyFileIo {
            path: path.to_path_buf(),
            source,
        });
    }

    Ok(())
}

fn normalize_key_id(raw: String) -> Result<String, SecurityError> {
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SecurityError::InvalidMasterKey(format!(
            "invalid key_id '{trimmed}': must be 1..=32 ASCII alphanumeric, '-' or '_' characters"
        )));
    }
    Ok(trimmed)
}

fn decode_key_material(encoded: &str) -> Result<Vec<u8>, SecurityError> {
    if encoded.len() == KEY_LEN * 2 && encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex::decode(encoded)
            .map_err(|err| SecurityError::InvalidMasterKey(format!("invalid hex key: {err}")));
    }

    BASE64_STD
        .decode(encoded)
        .map_err(|err| SecurityError::InvalidMasterKey(format!("invalid base64/hex key: {err}")))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn aead_roundtrip_and_aad_binding() {
        let key = MasterKey::generate("v1").ok();
        assert!(key.is_some());
        let Some(key) = key else {
            return;
        };

        let ring = KeyRing::from_single(key, MasterKeySource::InMemory);
        let enc = ring.encrypt(b"ctx:provider_1", b"my-secret-api-key");
        assert!(enc.is_ok());
        let Ok(enc) = enc else {
            return;
        };

        assert_eq!(enc.key_id, "v1");
        assert_ne!(enc.ciphertext, b"my-secret-api-key");

        let dec = ring.decrypt(b"ctx:provider_1", &enc);
        assert!(matches!(dec, Ok(ref pt) if pt == b"my-secret-api-key"));

        // Mismatched AAD must fail decryption.
        let wrong_aad = ring.decrypt(b"ctx:provider_2", &enc);
        assert!(matches!(wrong_aad, Err(SecurityError::DecryptionFailed)));

        // Tampered ciphertext must fail decryption.
        let mut tampered = enc.clone();
        if let Some(last) = tampered.ciphertext.last_mut() {
            *last ^= 0xFF;
        }
        let tamper_res = ring.decrypt(b"ctx:provider_1", &tampered);
        assert!(matches!(tamper_res, Err(SecurityError::DecryptionFailed)));
    }

    #[test]
    fn key_rotation_reencrypts_under_new_key_id() {
        let k1 = MasterKey::generate("v1").ok();
        let k2 = MasterKey::generate("v2").ok();
        assert!(k1.is_some() && k2.is_some());
        let (Some(k1), Some(k2)) = (k1, k2) else {
            return;
        };

        let ring1 = KeyRing::from_single(k1, MasterKeySource::InMemory);
        let enc_v1 = ring1.encrypt(b"canary", b"payload");
        assert!(enc_v1.is_ok());
        let Ok(enc_v1) = enc_v1 else {
            return;
        };

        let ring2 = ring1.with_rotated_active(k2);
        assert!(ring2.is_ok());
        let Ok(ring2) = ring2 else {
            return;
        };

        let enc_v2 = ring2.reencrypt(b"canary", &enc_v1);
        assert!(enc_v2.is_ok());
        let Ok(enc_v2) = enc_v2 else {
            return;
        };

        assert_eq!(enc_v2.key_id, "v2");
        let dec = ring2.decrypt(b"canary", &enc_v2);
        assert!(matches!(dec, Ok(ref pt) if pt == b"payload"));
    }

    #[test]
    fn key_file_generation_and_unix_permission_enforcement() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let key_path = tmp.path().join("master.key");
        let generated = generate_master_key_file(&key_path);
        assert!(generated.is_ok());

        let loaded = KeyRing::load(None, &key_path);
        assert!(loaded.is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let chmod = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644));
            assert!(chmod.is_ok());

            let rejected = KeyRing::load(None, &key_path);
            assert!(matches!(
                rejected,
                Err(SecurityError::InsecureKeyFilePermissions { mode: 0o644, .. })
            ));
        }
    }

    #[test]
    fn env_key_takes_precedence_over_missing_file() {
        let k = MasterKey::generate("env1").ok();
        assert!(k.is_some());
        let Some(k) = k else {
            return;
        };
        let line = k.to_file_line();
        let ring = KeyRing::load(Some(&line), Path::new("/tmp/nonexistent-open-master.key"));
        assert!(ring.is_ok());
        if let Ok(ring) = ring {
            assert_eq!(ring.active_key_id(), "env1");
            assert_eq!(ring.source(), &MasterKeySource::Env);
        }
    }
}
