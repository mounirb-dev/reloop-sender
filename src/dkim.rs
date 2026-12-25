//! DKIM signatures (RFC 6376): rsa-sha256, relaxed/relaxed.

use base64::{Engine, engine::general_purpose::STANDARD};
use rsa::{
    RsaPrivateKey,
    pkcs1v15::SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    sha2::{Digest, Sha256},
    signature::{SignatureEncoding, Signer},
};

const SIGNED: [&str; 12] = [
    "from", "to", "cc", "reply-to", "subject", "date", "message-id", "in-reply-to", "references",
    "mime-version", "content-type", "list-unsubscribe",
];

pub fn new_key() -> Result<String, String> {
    let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).map_err(|e| e.to_string())?;
    Ok(key.to_pkcs8_pem(LineEnding::LF).map_err(|e| e.to_string())?.to_string())
}

/// The value of the DNS record that publishes the key.
pub fn record(pem: &str) -> Result<String, String> {
    let key = RsaPrivateKey::from_pkcs8_pem(pem).map_err(|e| e.to_string())?;
    let der = key.to_public_key().to_public_key_der().map_err(|e| e.to_string())?;
    Ok(format!("v=DKIM1; k=rsa; p={}", STANDARD.encode(der.as_bytes())))
}

fn split(message: &[u8]) -> (&[u8], &[u8]) {
    match message.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(at) => (&message[..at + 2], &message[at + 4..]),
        None => (message, b""),
    }
}

/// Header fields as `(lowercase name, raw value with its folding)`.
pub fn headers(message: &[u8]) -> Vec<(String, String)> {
    let head = String::from_utf8_lossy(split(message).0).into_owned();
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in head.split_inclusive("\r\n") {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = fields.last_mut() {
                value.push_str(line);
            }
        } else if let Some((name, value)) = line.split_once(':') {
            fields.push((name.trim().to_ascii_lowercase(), value.to_owned()));
        }
    }
    fields
}

fn relax(value: &str) -> String {
    value.split([' ', '\t', '\r', '\n']).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

fn relax_body(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    let body = body.strip_suffix(b"\r\n").unwrap_or(body);
    for line in body.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let start = out.len();
        let mut space = false;
        for byte in line {
            if matches!(byte, b' ' | b'\t') {
                space = true;
                continue;
            }
            if std::mem::take(&mut space) {
                out.push(b' ');
            }
            out.push(*byte);
        }
        debug_assert!(out.len() >= start);
        out.extend_from_slice(b"\r\n");
    }
    while out.ends_with(b"\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    if out == b"\r\n" {
        out.clear();
    }
    out
}

/// The `DKIM-Signature` header to put in front of `message`.
pub fn sign(message: &[u8], domain: &str, selector: &str, pem: &str) -> Result<String, String> {
    let key = RsaPrivateKey::from_pkcs8_pem(pem).map_err(|e| e.to_string())?;
    let body_hash = STANDARD.encode(Sha256::digest(relax_body(split(message).1)));
    let fields = headers(message);

    let mut names = Vec::new();
    let mut input = String::new();
    for name in SIGNED {
        // Repeated fields are signed from the bottom up.
        for (_, value) in fields.iter().rev().filter(|(n, _)| n == name) {
            names.push(name);
            input.push_str(&format!("{name}:{}\r\n", relax(value)));
        }
    }
    let now = crate::now();
    let unsigned = format!(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; t={now};\r\n h={};\r\n bh={body_hash};\r\n b=",
        names.join(":"),
    );
    input.push_str(&format!("dkim-signature:{}", relax(&unsigned)));

    let signature = SigningKey::<Sha256>::new(key)
        .try_sign(input.as_bytes())
        .map_err(|e| e.to_string())?;
    let encoded = STANDARD.encode(signature.to_bytes());
    let folded = encoded
        .as_bytes()
        .chunks(72)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\r\n ");
    Ok(format!("DKIM-Signature: {unsigned}{folded}\r\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaxes_as_in_the_rfc() {
        assert_eq!(relax_body(b" C \r\nD \t E\r\n\r\n\r\n"), b" C\r\nD E\r\n");
        assert_eq!(relax_body(b"\r\n\r\n"), b"");
        assert_eq!(relax_body(b"no newline"), b"no newline\r\n");
        assert_eq!(relax(" X\r\n\t Y  "), "X Y");
    }
}
