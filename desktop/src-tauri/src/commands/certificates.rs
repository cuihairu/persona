//! Offline inspection. No network, shell, key persistence or trust-store changes.
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

pub(crate) fn certificates(input: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut rest = input.trim();
    let mut chain = Vec::new();
    while !rest.is_empty() {
        let body = rest
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .ok_or("Expected only PEM certificates")?;
        let (encoded, next) = body
            .split_once("-----END CERTIFICATE-----")
            .ok_or("Incomplete certificate")?;
        let der = STANDARD
            .decode(encoded.split_whitespace().collect::<String>())
            .map_err(|_| "Invalid certificate encoding")?;
        let (tail, _) = parse_x509_certificate(&der).map_err(|_| "Invalid X.509 certificate")?;
        if !tail.is_empty() {
            return Err("Unexpected trailing data".into());
        }
        chain.push(CertificateDer::from(der));
        rest = next.trim_start();
    }
    if chain.is_empty() {
        return Err("Missing certificate".into());
    }
    Ok(chain)
}

#[tauri::command]
pub fn inspect_certificate(pem: String, key: Option<String>) -> Result<serde_json::Value, String> {
    let chain = certificates(&pem)?;
    if let Some(key) = key {
        let private = PrivateKeyDer::from_pem_slice(key.as_bytes())
            .map_err(|_| "Expected an unencrypted PEM private key")?;
        let signer = rustls::crypto::ring::sign::any_supported_type(&private)
            .map_err(|_| "Unsupported key format")?;
        rustls::sign::CertifiedKey::new(chain.clone(), signer)
            .keys_match()
            .map_err(|_| "Key mismatch or unsupported algorithm")?;
    }
    let (_, leaf) = parse_x509_certificate(&chain[0]).map_err(|_| "Invalid certificate")?;
    let names: Vec<_> = leaf
        .subject_alternative_name()
        .map_err(|_| "Invalid SAN")?
        .into_iter()
        .flat_map(|ext| ext.value.general_names.iter())
        .map(|name| name.to_string())
        .collect();
    Ok(serde_json::json!({
        "subject":leaf.subject().to_string(), "issuer":leaf.issuer().to_string(),
        "serial":leaf.raw_serial_as_string(), "names":names, "count":chain.len(),
        "start":leaf.validity().not_before.timestamp(), "end":leaf.validity().not_after.timestamp(),
        "fingerprint":format!("{:X}",Sha256::digest(&chain[0]))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_inputs_fail_closed() {
        assert!(certificates("").is_err());
        assert!(certificates("-----BEGIN PRIVATE KEY-----").is_err());
        assert!(certificates("-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----").is_err());
    }

    #[test]
    #[ignore = "requires local OpenSSL 3 CLI"]
    fn inspect_chain_and_match_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("openssl.cnf");
        std::fs::write(&config, "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
        let make = |name: &str| {
            let key = dir.path().join(format!("{name}.key"));
            let cert = dir.path().join(format!("{name}.crt"));
            assert!(std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-noenc",
                    "-subj",
                    "/CN=test.invalid",
                    "-addext",
                    "subjectAltName=DNS:test.invalid",
                    "-keyout"
                ])
                .arg(&key)
                .arg("-out")
                .arg(&cert)
                .arg("-config")
                .arg(&config)
                .status()
                .unwrap()
                .success());
            (
                std::fs::read_to_string(cert).unwrap(),
                std::fs::read_to_string(key).unwrap(),
            )
        };
        let (leaf, key) = make("a");
        let (second, other) = make("b");
        let report = inspect_certificate(format!("{leaf}{second}"), Some(key.clone())).unwrap();
        assert_eq!(report["count"], 2);
        assert!(report["names"].to_string().contains("test.invalid"));
        assert!(inspect_certificate(leaf.clone(), Some(other)).is_err());
        assert!(certificates(&format!("{leaf}{key}")).is_err());
    }
}
