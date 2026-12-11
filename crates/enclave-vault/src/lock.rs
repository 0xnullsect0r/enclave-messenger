//! The app lock and the emergency PIN (`docs/14-storage.md` §5).
//!
//! Both are checked before the profile is open (a profile with a
//! passphrase is closed while locked), so they live in a small file next to
//! it, `lock.bin`:
//!
//! ```text
//! u8 version (2) ‖ u8 app PIN set ‖ u32 memory ‖ u32 iterations ‖ u32 parallelism
//!   ‖ salt (32) ‖ app check (32) ‖ emergency check (32) ‖ u32 timeout (seconds; 0 = never)
//!   ‖ u8 biometric (Touch ID or Windows Hello opens the app lock; version 1 has none)
//!   ‖ u8 Enclave PIN digits (0: a passphrase or none, 4, 6) ‖ u32 wrong tries in a row
//!   ‖ u64 no try before (Unix seconds)                    (version 3; 1 and 2 have none)
//! check = KMAC256(Argon2id(PIN, salt), "", 256, label)
//!   labels "enclave/v1/store/app-lock", "enclave/v1/store/emergency-pin"
//! ```
//!
//! A PIN that isn't set has random bytes in its place, so the file doesn't
//! say whether there is an emergency PIN (whether there is an app PIN shows
//! anyway: the window locks). One Argon2id run checks a PIN
//! against both. The app PIN locks the window of a profile without a
//! passphrase (the passphrase is the lock of one that has it); the
//! emergency PIN works wherever a PIN or the passphrase is asked for, and
//! crypto-erases the profile.

use enclave_crypto::pwhash::{self, PwParams};
use enclave_crypto::rng::HedgedRng;
use subtle::ConstantTimeEq;

const VERSION: u8 = 3;
/// Version 1's length; version 2 adds the biometric byte, version 3 the
/// Enclave PIN's length and the wrong tries.
const LEN_V1: usize = 2 + 12 + 32 + 32 + 32 + 4;
const LEN_V2: usize = LEN_V1 + 1;
const LEN: usize = LEN_V2 + 1 + 4 + 8;
const L_APP: &str = "enclave/v1/store/app-lock";
const L_EMERGENCY: &str = "enclave/v1/store/emergency-pin";
/// Shortest app or emergency PIN.
pub const MIN_PIN: usize = 4;
/// The default time without use before the app locks (5 minutes).
pub const DEFAULT_TIMEOUT: u32 = 300;
/// Wrong tries before they are spaced out.
pub const FREE_TRIES: u32 = 5;
/// The keystore secret that holds the Enclave PIN for biometric unlock
/// (hardware-bound to a fresh biometric check on Android).
pub const PIN_SECRET: &str = "enclave-pin-unlock";

/// What is wrong with `pin` as a new Enclave PIN: it is 4 or 6 digits.
pub fn pin_problem(pin: &str) -> Option<&'static str> {
    if !pin.bytes().all(|b| b.is_ascii_digit()) {
        Some("An Enclave PIN is digits only.")
    } else if pin.len() != 4 && pin.len() != 6 {
        Some("An Enclave PIN has 4 or 6 digits.")
    } else {
        None
    }
}

/// The Enclave PIN as a 32-byte keystore secret: its length, its digits,
/// zeros.
pub fn pin_to_secret(pin: &str) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    if pin_problem(pin).is_some() {
        return None;
    }
    let mut s = zeroize::Zeroizing::new([0u8; 32]);
    s[0] = pin.len() as u8;
    s[1..=pin.len()].copy_from_slice(pin.as_bytes());
    Some(s)
}

/// The PIN back from [`pin_to_secret`].
pub fn pin_from_secret(s: &[u8; 32]) -> Option<zeroize::Zeroizing<String>> {
    let n = usize::from(s[0]);
    let digits = s.get(1..=n)?;
    let pin = zeroize::Zeroizing::new(std::str::from_utf8(digits).ok()?.to_string());
    pin_problem(&pin).is_none().then_some(pin)
}

/// How long to wait after `tries` wrong ones in a row: nothing for the
/// first [`FREE_TRIES`], then 30 s, doubling up to an hour.
pub fn backoff_secs(tries: u32) -> u64 {
    if tries < FREE_TRIES {
        0
    } else {
        (30u64 << (tries - FREE_TRIES).min(7)).min(3600)
    }
}

/// What a PIN entered at the lock screen is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entered {
    /// The app PIN.
    App,
    /// The emergency PIN: erase.
    Emergency,
    /// Neither (perhaps the profile's passphrase).
    Neither,
}

/// The lock settings.
#[derive(Clone)]
pub struct LockFile {
    params: PwParams,
    salt: [u8; 32],
    app: [u8; 32],
    emergency: [u8; 32],
    /// An app PIN is set.
    pub app_set: bool,
    /// Seconds without use before locking (0: never).
    pub timeout: u32,
    /// Biometrics open the lock: the app PIN's, or the Enclave PIN's
    /// (from the keystore secret [`PIN_SECRET`]); never root actions.
    pub biometric: bool,
    /// The profile is protected by an Enclave PIN of this many digits (4
    /// or 6); 0: by a passphrase (from before the PIN) or nothing.
    pub pin_len: u8,
    /// Wrong PINs or passphrases in a row, kept across restarts.
    pub tries: u32,
    /// No try before this (Unix seconds).
    pub wait_until: u64,
}

fn check(pin: &str, salt: &[u8; 32], params: PwParams, label: &str) -> Option<[u8; 32]> {
    let k = pwhash::derive(pin.as_bytes(), salt, params).ok()?;
    Some(enclave_crypto::kmac::kmac256(&k[..], b"", label))
}

impl LockFile {
    /// No PINs, the default timeout.
    pub fn new(params: PwParams, rng: &mut HedgedRng) -> Option<Self> {
        Some(Self {
            params,
            salt: rng.array("app/lock-salt").ok()?,
            app: rng.array("app/lock-fill").ok()?,
            emergency: rng.array("app/lock-fill").ok()?,
            app_set: false,
            timeout: DEFAULT_TIMEOUT,
            biometric: false,
            pin_len: 0,
            tries: 0,
            wait_until: 0,
        })
    }

    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(LEN);
        v.push(VERSION);
        v.push(u8::from(self.app_set));
        v.extend_from_slice(&self.params.memory_kib.to_be_bytes());
        v.extend_from_slice(&self.params.iterations.to_be_bytes());
        v.extend_from_slice(&self.params.parallelism.to_be_bytes());
        v.extend_from_slice(&self.salt);
        v.extend_from_slice(&self.app);
        v.extend_from_slice(&self.emergency);
        v.extend_from_slice(&self.timeout.to_be_bytes());
        v.push(u8::from(self.biometric));
        v.push(self.pin_len);
        v.extend_from_slice(&self.tries.to_be_bytes());
        v.extend_from_slice(&self.wait_until.to_be_bytes());
        v
    }

    /// A wrong try at `now` (Unix seconds): counted, and the next one
    /// waits as [`backoff_secs`] says. Returns the wait.
    pub fn wrong(&mut self, now: u64) -> u64 {
        self.tries = self.tries.saturating_add(1);
        let wait = backoff_secs(self.tries);
        self.wait_until = now.saturating_add(wait);
        wait
    }

    /// A right one: the count starts over.
    pub fn right(&mut self) {
        self.tries = 0;
        self.wait_until = 0;
    }

    /// Seconds still to wait at `now` before a try.
    pub fn wait_left(&self, now: u64) -> u64 {
        self.wait_until.saturating_sub(now)
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let ok = match b.first() {
            Some(1) => b.len() == LEN_V1,
            Some(2) => b.len() == LEN_V2 && b[LEN_V2 - 1] <= 1,
            Some(&VERSION) => {
                b.len() == LEN && b[LEN_V2 - 1] <= 1 && matches!(b[LEN_V2], 0 | 4 | 6)
            }
            _ => false,
        };
        if !ok || b[1] > 1 {
            return None;
        }
        let u = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let arr = |i: usize| -> Option<[u8; 32]> { b.get(i..i + 32)?.try_into().ok() };
        Some(Self {
            params: PwParams {
                memory_kib: u(2),
                iterations: u(6),
                parallelism: u(10),
            },
            salt: arr(14)?,
            app: arr(46)?,
            emergency: arr(78)?,
            app_set: b[1] == 1,
            timeout: u(110),
            biometric: b.get(LEN_V2 - 1) == Some(&1),
            pin_len: b.get(LEN_V2).copied().unwrap_or(0),
            tries: if b[0] == VERSION { u(LEN_V2 + 1) } else { 0 },
            wait_until: b
                .get(LEN_V2 + 5..LEN)
                .and_then(|x| x.try_into().ok())
                .map_or(0, u64::from_be_bytes),
        })
    }

    /// Set the app PIN (`None`: none).
    pub fn set_app(&mut self, pin: Option<&str>, rng: &mut HedgedRng) -> Option<()> {
        self.app = match pin {
            Some(p) => check(p, &self.salt, self.params, L_APP)?,
            None => rng.array("app/lock-fill").ok()?,
        };
        self.app_set = pin.is_some();
        Some(())
    }

    /// Set the emergency PIN (`None`: none).
    pub fn set_emergency(&mut self, pin: Option<&str>, rng: &mut HedgedRng) -> Option<()> {
        self.emergency = match pin {
            Some(p) => check(p, &self.salt, self.params, L_EMERGENCY)?,
            None => rng.array("app/lock-fill").ok()?,
        };
        Some(())
    }

    /// What `pin` is (one Argon2id run for both).
    pub fn entered(&self, pin: &str) -> Entered {
        let Ok(k) = pwhash::derive(pin.as_bytes(), &self.salt, self.params) else {
            return Entered::Neither;
        };
        let app: [u8; 32] = enclave_crypto::kmac::kmac256(&k[..], b"", L_APP);
        let em: [u8; 32] = enclave_crypto::kmac::kmac256(&k[..], b"", L_EMERGENCY);
        if bool::from(em.ct_eq(&self.emergency)) {
            Entered::Emergency
        } else if self.app_set && bool::from(app.ct_eq(&self.app)) {
            Entered::App
        } else {
            Entered::Neither
        }
    }
}

/// Erase the profile in `dir` without opening it (the panic wipe, also
/// from the command line: `enclave --panic-wipe`): every keystore secret
/// is destroyed, in the platform keystore or overwritten in files (which
/// alone makes the database unreadable), then the database and the lock
/// settings go.
pub fn erase_profile(dir: &std::path::Path) -> std::io::Result<()> {
    crate::keystore::erase(dir)?;
    for f in ["profile.redb", "profile.redb.pre-migration", "lock.bin"] {
        match std::fs::remove_file(dir.join(f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_told_apart() {
        let mut rng = HedgedRng::new().unwrap();
        let mut f = LockFile::new(PwParams::FLOOR, &mut rng).unwrap();
        assert_eq!(f.entered("1234"), Entered::Neither);
        f.set_app(Some("1234"), &mut rng).unwrap();
        f.set_emergency(Some("9999"), &mut rng).unwrap();
        f.timeout = 60;
        let g = LockFile::decode(&f.encode()).unwrap();
        assert_eq!(g.entered("1234"), Entered::App);
        assert_eq!(g.entered("9999"), Entered::Emergency);
        assert_eq!(g.entered("0000"), Entered::Neither);
        assert_eq!(g.timeout, 60);
        // Without an emergency PIN the file is the same size and its slot
        // random.
        let mut h = g.clone();
        h.set_emergency(None, &mut rng).unwrap();
        assert_eq!(h.encode().len(), g.encode().len());
        assert_eq!(h.entered("9999"), Entered::Neither);
        assert!(
            LockFile::decode(&h.encode()[..LEN - 2]).is_none(),
            "cut short"
        );
        assert!(g.app_set);
        // Biometrics kept; a version 1 file (no byte for it) still reads.
        let mut b = g.clone();
        b.biometric = true;
        assert!(LockFile::decode(&b.encode()).unwrap().biometric);
        let mut v1 = g.encode();
        v1.truncate(LEN_V1);
        v1[0] = 1;
        let old = LockFile::decode(&v1).unwrap();
        assert!(!old.biometric && old.entered("1234") == Entered::App);
        // Version 2 (no PIN length, no tries) still reads.
        let mut v2 = b.encode();
        v2.truncate(LEN_V2);
        v2[0] = 2;
        let two = LockFile::decode(&v2).unwrap();
        assert!(two.biometric && two.pin_len == 0 && two.tries == 0);
    }

    #[test]
    fn the_enclave_pin_is_4_or_6_digits_and_tries_are_kept() {
        for ok in ["1234", "000000"] {
            assert_eq!(pin_problem(ok), None);
            let s = pin_to_secret(ok).unwrap();
            assert_eq!(pin_from_secret(&s).unwrap().as_str(), ok);
        }
        for bad in ["123", "12345", "1234567", "12a4", "", "١٢٣٤"] {
            assert!(pin_problem(bad).is_some(), "{bad}");
            assert!(pin_to_secret(bad).is_none());
        }
        assert!(pin_from_secret(&[0; 32]).is_none());

        let mut rng = HedgedRng::new().unwrap();
        let mut f = LockFile::new(PwParams::FLOOR, &mut rng).unwrap();
        f.pin_len = 6;
        for _ in 0..FREE_TRIES - 1 {
            assert_eq!(f.wrong(1000), 0);
        }
        assert_eq!(f.wrong(1000), 30, "the fifth wrong try waits 30 s");
        assert_eq!(f.wrong(1000), 60);
        // Kept across a restart (the file), not reset by one.
        let g = LockFile::decode(&f.encode()).unwrap();
        assert_eq!(
            (g.pin_len, g.tries, g.wait_left(1000)),
            (6, FREE_TRIES + 1, 60)
        );
        assert_eq!(g.wait_left(1100), 0);
        let mut h = g.clone();
        for _ in 0..40 {
            h.wrong(0);
        }
        assert_eq!(h.wait_left(0), 3600, "at most an hour");
        h.right();
        assert_eq!((h.tries, h.wait_left(0)), (0, 0));
        assert!(
            LockFile::decode(&{
                let mut x = g.encode();
                x[LEN_V2] = 5;
                x
            })
            .is_none()
        );
    }

    #[test]
    fn panic_wipe_from_outside() {
        use enclave_store::Keystore as _;
        let dir = std::env::temp_dir().join(format!("enclave-wipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ks = enclave_store::FileKeystore::new(dir.join("keys")).unwrap();
        ks.create("enclave-profile-secret", &[7; 32]).unwrap();
        ks.create("enclave-shred-3", &[8; 32]).unwrap();
        std::fs::write(dir.join("profile.redb"), b"db").unwrap();
        std::fs::write(dir.join("lock.bin"), b"lock").unwrap();
        erase_profile(&dir).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "nothing left");
        erase_profile(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
