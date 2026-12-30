use std::fs::{File, metadata};
use std::io::Read;
use std::path::Path;

use ring::signature::{ED25519, UnparsedPublicKey};

// RFC 8410 §4 の固定長 DER ヘッダー。末尾 32 バイトが公開鍵。
const SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const SPKI_SIZE: usize = 44;
const SIGNATURE_SIZE: usize = 64;

pub fn verify(data: &[u8], key: &Path, sig: &Path) -> Result<(), &'static str> {
    let spki = read_exact_file::<SPKI_SIZE>(key).ok_or("invalid_config_public_key")?;
    let public_key = spki
        .strip_prefix(SPKI_PREFIX)
        .ok_or("invalid_config_public_key")?;
    let signature = read_exact_file::<SIGNATURE_SIZE>(sig).ok_or("invalid_config_signature")?;
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(data, &signature)
        .map_err(|_| "invalid_config_signature")
}

fn read_exact_file<const SIZE: usize>(path: &Path) -> Option<[u8; SIZE]> {
    let info = metadata(path).ok()?;
    if !info.is_file() || info.len() != SIZE as u64 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut bytes = [0; SIZE];
    file.read_exact(&mut bytes).ok()?;
    file.read_exact(&mut [0])
        .is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
        .then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn verifies_exact_config_bytes_and_rejects_invalid_artifacts() {
        let random = SystemRandom::new();
        let seed = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(seed.as_ref()).unwrap();
        let other_seed = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let other_pair = Ed25519KeyPair::from_pkcs8(other_seed.as_ref()).unwrap();
        let suffix = ring::rand::generate::<[u8; 16]>(&random).unwrap().expose();
        let nonce = u128::from_ne_bytes(suffix);
        let temp_dir = std::env::temp_dir().join(format!("unifasty-signed-{nonce:032x}"));
        std::fs::create_dir(&temp_dir).unwrap();
        let key = temp_dir.join("public.der");
        let sig = temp_dir.join("config.sig");
        let data = b"{\"schema_version\":1}\n";
        let spki = [SPKI_PREFIX, pair.public_key().as_ref()].concat();
        let valid_signature = pair.sign(data);
        std::fs::write(&key, &spki).unwrap();
        std::fs::write(&sig, valid_signature.as_ref()).unwrap();

        let valid = verify(data, &key, &sig);
        let altered = verify(b"{\"schema_version\":1}", &key, &sig);
        let wrong_key = [SPKI_PREFIX, other_pair.public_key().as_ref()].concat();
        std::fs::write(&key, wrong_key).unwrap();
        let untrusted = verify(data, &key, &sig);
        let mut malformed_spki = spki.clone();
        malformed_spki[8] = 0x6e; // X25519 の OID。
        std::fs::write(&key, malformed_spki).unwrap();
        let malformed = verify(data, &key, &sig);
        std::fs::write(&key, [spki.as_slice(), &[0]].concat()).unwrap();
        let trailing_key_data = verify(data, &key, &sig);
        std::fs::write(&key, spki).unwrap();
        std::fs::write(&sig, [valid_signature.as_ref(), &[0]].concat()).unwrap();
        let trailing_sig_data = verify(data, &key, &sig);
        std::fs::remove_file(&sig).unwrap();
        let missing = verify(data, &key, &sig);
        std::fs::remove_file(&key).unwrap();
        std::fs::remove_dir(&temp_dir).unwrap();

        assert_eq!(valid, Ok(()));
        assert_eq!(altered, Err("invalid_config_signature"));
        assert_eq!(untrusted, Err("invalid_config_signature"));
        assert_eq!(malformed, Err("invalid_config_public_key"));
        assert_eq!(trailing_key_data, Err("invalid_config_public_key"));
        assert_eq!(trailing_sig_data, Err("invalid_config_signature"));
        assert_eq!(missing, Err("invalid_config_signature"));
    }
}
