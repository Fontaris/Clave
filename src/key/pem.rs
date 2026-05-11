use base64::Engine as _;

use crate::error::{Error, Result};

const PEM_LINE_WIDTH: usize = 64;

pub(crate) fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(PEM_LINE_WIDTH) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

pub(crate) fn pem_decode(pem: &str, expected_label: &str) -> Result<Vec<u8>> {
    let lines: Vec<&str> = pem.lines().collect();
    if lines.len() < 2 {
        return Err(Error::InvalidKeyFormat("PEM too short".into()));
    }
    let header = lines[0].trim();
    let expected_header = format!("-----BEGIN {expected_label}-----");
    if header != expected_header {
        return Err(Error::InvalidKeyFormat(format!(
            "expected PEM header '{expected_header}', got '{header}'"
        )));
    }
    let footer = lines[lines.len() - 1].trim();
    let expected_footer = format!("-----END {expected_label}-----");
    if footer != expected_footer {
        return Err(Error::InvalidKeyFormat(format!(
            "expected PEM footer '{expected_footer}', got '{footer}'"
        )));
    }
    let b64_body: String = lines[1..lines.len() - 1]
        .iter()
        .map(|l| l.trim())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(&b64_body)
        .map_err(|e| Error::InvalidKeyFormat(format!("PEM base64 decode: {e}")))
}
