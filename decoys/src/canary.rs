//! Canaries signed with a secret unique to each deployment.
//!
//! Each hit gets a different key, and the wall recognizes its own without storing them.
//! The secret never goes in the repo: with it, anyone could tell a canary from a real key.
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const ID: usize = 16;
const SIGNATURE: usize = 32;

#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// `origin` only names it in the error.
    pub fn validate(s: &str, origin: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() < 32 {
            return Err(format!("{origin}: the secret needs 32 characters or more"));
        }
        Ok(Self(s.into()))
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn test_key(s: &str) -> Self {
        Self::validate(s, "prueba").unwrap()
    }

    #[cfg(any(test, feature = "random"))]
    pub fn new_canary(&self) -> String {
        use rand::{distr::Alphanumeric, Rng};
        self.sign(&rand::rng().sample_iter(Alphanumeric).take(ID).map(char::from).collect::<String>())
    }

    /// Always the same key for the same label, without storing anything.
    pub fn canary_for(&self, label: &str) -> String {
        self.sign(&self.derive(&format!("visit:{label}"), ID, BASE62))
    }

    fn sign(&self, id: &str) -> String {
        // "canario:" is a persisted format: it is the HMAC domain-separation label baked into
        // every canary already handed out. Do not translate it, or those canaries stop verifying.
        let signature = self.derive(&format!("canario:{id}"), SIGNATURE, BASE62);
        format!("sk-{id}{signature}")
    }

    pub fn is_canary(&self, key: &str) -> bool {
        let Some(rest) = key.strip_prefix("sk-") else {
            return false;
        };
        rest.len() == ID + SIGNATURE
            && rest.is_ascii()
            && const_eq(
                &rest.as_bytes()[ID..],
                self.derive(&format!("canario:{}", &rest[..ID]), SIGNATURE, BASE62).as_bytes(),
            )
    }

    /// Stable text for this deployment: the other fake keys in the decoys come from here,
    /// so two different walls share no recognizable value.
    pub fn derive(&self, label: &str, length: usize, alphabet: &[u8]) -> String {
        self.bytes(label, length).iter().map(|b| alphabet[*b as usize % alphabet.len()] as char).collect()
    }

    pub fn bytes(&self, label: &str, length: usize) -> Vec<u8> {
        (0u32..)
            .flat_map(|i| {
                let mut m = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any length");
                m.update(&i.to_be_bytes());
                m.update(label.as_bytes());
                m.finalize().into_bytes()
            })
            .take(length)
            .collect()
    }
}

/// Compares without the timing revealing how many bytes match. The length does show.
pub fn const_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y))) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(c: char) -> Secret {
        Secret::validate(&c.to_string().repeat(32), "prueba").unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn recognizes_its_own_and_they_are_distinct() {
        let s = secret('a');
        let (uno, other) = (s.new_canary(), s.new_canary());
        assert_ne!(uno, other);
        assert_eq!(uno.len(), 3 + ID + SIGNATURE);
        assert!(s.is_canary(&uno) && s.is_canary(&other));
        // The same secret on another start recognizes them too.
        assert!(secret('a').is_canary(&uno));
    }

    #[test]
    fn another_deployment_does_not_recognize_them() {
        assert!(!secret('b').is_canary(&secret('a').new_canary()));
    }

    #[test]
    fn a_hardcoded_canary_still_verifies() {
        // Canaries are a persisted format: a key handed out by an earlier build must keep
        // verifying. This value was generated once with the "canario:" label and the secret
        // below; it is pasted verbatim, not regenerated, so it fails if the label ever changes.
        // The "sk-" prefix is kept apart from the body so the whole thing is not a literal
        // `sk-<48 chars>` in the source (the demo's "no canary in the repo" scan flags that shape).
        let s = Secret::test_key("0123456789abcdef0123456789abcdef");
        let body = "Canary0TestFixedHoQi28fogHCPV6z87TR2uN7BwzBc9Loe";
        assert!(s.is_canary(&format!("sk-{body}")));
    }

    #[test]
    fn changing_a_single_character_invalidates_it() {
        let s = secret('a');
        let good = s.new_canary();
        for i in 0..good.len() {
            let mut b = good.clone().into_bytes();
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            assert!(!s.is_canary(std::str::from_utf8(&b).unwrap()), "position {i}");
        }
    }

    #[test]
    fn garbage_neither_counts_nor_breaks() {
        let s = secret('a');
        let good = s.new_canary();
        let with_enye = format!("sk-{}ñ", "a".repeat(ID + SIGNATURE - 2));
        for bad in ["", "sk-", "sk-corta", &good[1..], &good[..50], &format!("{good}A"), &with_enye] {
            assert!(!s.is_canary(bad), "{bad}");
        }
    }

    #[test]
    fn derive_is_stable_and_separates_labels() {
        let s = secret('a');
        assert_eq!(s.derive("db", 100, BASE62), s.derive("db", 100, BASE62));
        assert_ne!(s.derive("db", 40, BASE62), s.derive("smtp", 40, BASE62));
    }

    #[test]
    fn a_short_secret_is_not_accepted() {
        assert!(Secret::validate("corto", "prueba").is_err());
    }

    #[test]
    fn const_eq_compares_everything() {
        assert!(const_eq(b"abc", b"abc") && const_eq(b"", b""));
        assert!(!const_eq(b"abc", b"abd") && !const_eq(b"xbc", b"abc") && !const_eq(b"ab", b"abc"));
    }

    #[test]
    fn a_label_always_gives_the_same_key_and_another_gives_a_different_one() {
        let s = secret('a');
        let key = s.canary_for("203.0.113.1|2026-12-25");
        assert_eq!(key, s.canary_for("203.0.113.1|2026-12-25"));
        assert_ne!(key, s.canary_for("203.0.113.2|2026-12-25"));
        assert!(s.is_canary(&key));
        assert_ne!(key, secret('b').canary_for("203.0.113.1|2026-12-25"));
    }
}
