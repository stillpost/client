//! Native secure storage for this device's secret keys.
//!
//! What goes there: the two device key seeds (the Ed448 + ML-DSA signer,
//! the X448 + ML-KEM KEM key, in [`crate::client::Identity`]). What never
//! does: the root key, which is never written to a device store, and the
//! recovery phrase, which a client "MUST NOT store ... in a keychain or
//! password manager on the user's behalf" (devices draft). With native
//! storage on (`Config::secure_storage`), the JSON store keeps only
//! public material and the seeds live in the platform's credential
//! store.
//!
//! The backend is the platform's own, through `keyring`: the Keychain
//! on macOS and iOS, the Windows Credential Manager, the Secret Service
//! (GNOME Keyring, KWallet) on Linux, and the Android Keystore on
//! Android. The Secure Enclave is not used for these keys: it creates
//! P-256 (or Ed25519) keys inside itself and never imports Ed448,
//! ML-DSA, X448 or ML-KEM material, so the Keychain, which holds any
//! secret, is the native mechanism that fits them.
//!
//! Without the `keystore` feature the platform store is unavailable and
//! asking for it is an error, never a silent fallback to the file.

use crate::client::{Error, Identity, Result, hex_decode, hex_encode};

/// The service name platform entries are filed under.
pub const SERVICE: &str = "dev.stillpost.pamp";

/// Entry labels: the two device key seeds.
pub const SIG_SEED: &str = "device-sig-seed";
pub const KEM_SEED: &str = "device-kem-seed";

/// A secret store: the platform credential store, or memory in tests.
pub trait SecretStore {
    fn get(&self, account: &str, label: &str) -> Result<Option<Vec<u8>>>;
    fn set(&self, account: &str, label: &str, value: &[u8]) -> Result<()>;
    fn delete(&self, account: &str, label: &str) -> Result<()>;
}

#[cfg(feature = "keystore")]
fn entry_user(account: &str, label: &str) -> String {
    format!("{account}/{label}")
}

/// The platform's credential store (the `keystore` feature).
#[cfg(feature = "keystore")]
pub struct PlatformStore;

#[cfg(feature = "keystore")]
impl PlatformStore {
    fn entry(account: &str, label: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, &entry_user(account, label))
            .map_err(|e| Error::Crypto(format!("native key storage: {e}")))
    }
}

#[cfg(feature = "keystore")]
impl SecretStore for PlatformStore {
    fn get(&self, account: &str, label: &str) -> Result<Option<Vec<u8>>> {
        match Self::entry(account, label)?.get_password() {
            Ok(hex) => Ok(Some(hex_decode(&hex)?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::Crypto(format!("native key storage: {e}"))),
        }
    }

    fn set(&self, account: &str, label: &str, value: &[u8]) -> Result<()> {
        Self::entry(account, label)?
            .set_password(&hex_encode(value))
            .map_err(|e| Error::Crypto(format!("native key storage: {e}")))
    }

    fn delete(&self, account: &str, label: &str) -> Result<()> {
        match Self::entry(account, label)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Error::Crypto(format!("native key storage: {e}"))),
        }
    }
}

/// The platform store, or an error when the build has no `keystore`
/// feature.
pub fn platform_store() -> Result<Box<dyn SecretStore>> {
    #[cfg(feature = "keystore")]
    {
        Ok(Box::new(PlatformStore))
    }
    #[cfg(not(feature = "keystore"))]
    {
        Err(Error::Crypto(
            "native key storage needs the keystore feature of stillpost-client".into(),
        ))
    }
}

/// Moves `identity`'s device key seeds into `store` and clears them from
/// the identity, which can then be written without secrets.
pub fn stow(identity: &mut Identity, store: &dyn SecretStore) -> Result<()> {
    use zeroize::Zeroize;
    if !identity.device_sig_seed.is_empty() {
        store.set(
            &identity.account_id,
            SIG_SEED,
            &hex_decode(&identity.device_sig_seed)?,
        )?;
        identity.device_sig_seed.zeroize();
        identity.device_sig_seed.clear();
    }
    if !identity.device_kem_seed.is_empty() {
        store.set(
            &identity.account_id,
            KEM_SEED,
            &hex_decode(&identity.device_kem_seed)?,
        )?;
        identity.device_kem_seed.zeroize();
        identity.device_kem_seed.clear();
    }
    Ok(())
}

/// Fills `identity`'s device key seeds back from `store`, leaving what it
/// already holds (a store written before native storage was on keeps its
/// seeds until the next save stows them). Returns whether anything came
/// from the store.
pub fn restore(identity: &mut Identity, store: &dyn SecretStore) -> Result<bool> {
    let mut from_store = false;
    if identity.device_sig_seed.is_empty() {
        if let Some(seed) = store.get(&identity.account_id, SIG_SEED)? {
            identity.device_sig_seed = hex_encode(&seed);
            from_store = true;
        }
    }
    if identity.device_kem_seed.is_empty() {
        if let Some(seed) = store.get(&identity.account_id, KEM_SEED)? {
            identity.device_kem_seed = hex_encode(&seed);
            from_store = true;
        }
    }
    Ok(from_store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Memory(Mutex<HashMap<(String, String), Vec<u8>>>);

    impl SecretStore for Memory {
        fn get(&self, account: &str, label: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(account.into(), label.into()))
                .cloned())
        }
        fn set(&self, account: &str, label: &str, value: &[u8]) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((account.into(), label.into()), value.to_vec());
            Ok(())
        }
        fn delete(&self, account: &str, label: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .remove(&(account.into(), label.into()));
            Ok(())
        }
    }

    #[test]
    fn seeds_move_to_the_store_and_back() {
        let dir = std::env::temp_dir().join(format!("stillpost-keystore-{}", std::process::id()));
        let (client, _) =
            crate::client::Client::setup(crate::client::Config::new(&dir, "test")).unwrap();
        let mut identity = client.identity.clone();
        let sig = identity.device_sig_seed.clone();
        let kem = identity.device_kem_seed.clone();
        assert!(!sig.is_empty() && !kem.is_empty());
        let store = Memory::default();
        stow(&mut identity, &store).unwrap();
        assert!(identity.device_sig_seed.is_empty());
        assert!(identity.device_kem_seed.is_empty());
        // What is written has no secret in it.
        let raw = serde_json::to_string(&identity).unwrap();
        assert!(!raw.contains(&sig) && !raw.contains(&kem));
        // A second stow with nothing to move changes nothing.
        stow(&mut identity, &store).unwrap();
        assert!(restore(&mut identity, &store).unwrap());
        assert_eq!(identity.device_sig_seed, sig);
        assert_eq!(identity.device_kem_seed, kem);
        // Nothing more to restore.
        assert!(!restore(&mut identity, &store).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }
}
