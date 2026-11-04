//! Ed25519 detached signatures over the exact bytes of a scope file (scope spec §1).
//!
//! Phase 0 keeps the signing key in a file with 0600 permissions. Phase 1 moves it into the OS keychain.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    #[error("invalid key: {0}")]
    Key(String),
    #[error("invalid signature encoding")]
    Encoding,
    #[error("signature doesn't verify with any trusted key")]
    Untrusted,
    #[error("no randomness available: {0}")]
    Rng(String),
}

/// A new signing key. Returns `(secret_hex, public_hex)`.
pub fn keygen() -> Result<(String, String), SignError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| SignError::Rng(e.to_string()))?;
    let sk = SigningKey::from_bytes(&seed);
    Ok((hex::encode(seed), hex::encode(sk.verifying_key().to_bytes())))
}

fn decode<const N: usize>(s: &str) -> Result<[u8; N], SignError> {
    hex::decode(s.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| SignError::Key(format!("expected {N} hex-encoded bytes")))
}

pub fn public_key(secret_hex: &str) -> Result<String, SignError> {
    Ok(hex::encode(SigningKey::from_bytes(&decode::<32>(secret_hex)?).verifying_key().to_bytes()))
}

/// Sign `bytes`; returns the hex signature (the content of the `.sig` file).
pub fn sign(bytes: &[u8], secret_hex: &str) -> Result<String, SignError> {
    let sk = SigningKey::from_bytes(&decode::<32>(secret_hex)?);
    Ok(hex::encode(sk.sign(bytes).to_bytes()))
}

/// Verify `sig_hex` over `bytes` against the trusted public keys. Returns the key that verified.
pub fn verify(bytes: &[u8], sig_hex: &str, trusted_hex: &[String]) -> Result<String, SignError> {
    let sig_bytes = hex::decode(sig_hex.trim()).map_err(|_| SignError::Encoding)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| SignError::Encoding)?;
    let sig = Signature::from_bytes(&sig_arr);
    for k in trusted_hex {
        let Ok(vk) = VerifyingKey::from_bytes(&decode::<32>(k)?) else { continue };
        if vk.verify_strict(bytes, &sig).is_ok() {
            return Ok(k.trim().to_string());
        }
    }
    Err(SignError::Untrusted)
}

/// Parse a trust file: one hex public key per line; `#` comments and blank lines ignored.
pub fn parse_trusted(text: &str) -> Vec<String> {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()).map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let (sk, pk) = keygen().unwrap();
        assert_eq!(public_key(&sk).unwrap(), pk);
        let sig = sign(b"format = \"vf.scope/1\"\n", &sk).unwrap();
        assert_eq!(verify(b"format = \"vf.scope/1\"\n", &sig, std::slice::from_ref(&pk)).unwrap(), pk);
    }

    #[test]
    fn one_changed_byte_fails() {
        let (sk, pk) = keygen().unwrap();
        let sig = sign(b"a = 1\n", &sk).unwrap();
        assert_eq!(verify(b"a = 1 \n", &sig, &[pk]), Err(SignError::Untrusted));
    }

    #[test]
    fn an_untrusted_signer_fails() {
        let (sk, _) = keygen().unwrap();
        let (_, other) = keygen().unwrap();
        let sig = sign(b"x", &sk).unwrap();
        assert_eq!(verify(b"x", &sig, &[other]), Err(SignError::Untrusted));
    }

    #[test]
    fn trust_file_parsing() {
        assert_eq!(parse_trusted("# mine\n abc \n\n def # laptop\n"), vec!["abc", "def"]);
    }
}
