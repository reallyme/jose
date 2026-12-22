// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{EmbeddedDocument, JwsSuite, Manifest, VectorFile, JWS_FILE, MANIFEST_FILE};
use std::path::Path;

#[test]
fn manifest_rejects_unknown_fields_and_invalid_counts() -> std::io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let input = std::fs::read_to_string(root.join(MANIFEST_FILE))?;
    assert!(Manifest::decode(input.as_bytes()).is_ok());
    for changed in [
        input.replacen('{', r#"{"extra": true,"#, 1),
        input.replacen(r#""id":"#, r#""extra": true, "id":"#, 1),
        input.replacen(r#""case_count": "#, r#""case_count": -"#, 1),
    ] {
        assert!(Manifest::decode(changed.as_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn embedded_values_retain_integer_precision_and_reject_trailing_input() {
    let decoded = EmbeddedDocument::decode(b"9007199254740993");
    assert_eq!(
        decoded.ok().and_then(|doc| doc.value.as_u64()),
        Some(9_007_199_254_740_993)
    );
    assert!(EmbeddedDocument::decode(b"true false").is_err());
}

#[test]
fn required_case_fields_cannot_be_omitted() -> std::io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let input = std::fs::read_to_string(root.join(JWS_FILE))?;
    assert!(JwsSuite::decode(input.as_bytes()).is_ok());
    let changed = input.replacen("public_key_hex", "unknown", 1);
    assert!(JwsSuite::decode(changed.as_bytes()).is_err());
    Ok(())
}

#[test]
fn panva_metadata_is_closed_and_consistent() -> std::io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let input = std::fs::read_to_string(root.join(super::PANVA_FILE))?;
    let extra = input.replacen('{', r#"{"extra": true,"#, 1);
    assert!(super::PanvaSuite::decode(extra.as_bytes()).is_err());
    let mut suite = super::PanvaSuite::decode(input.as_bytes())?;
    let signed = suite
        .cases
        .iter_mut()
        .find(|item| item.format == "jws-compact")
        .unwrap();
    signed.expected_valid = Some(false);
    assert!(super::audit_panva_case(signed).is_err());
    let encrypted = suite
        .cases
        .iter_mut()
        .find(|item| item.format == "jwe-compact")
        .unwrap();
    encrypted.plaintext_json_utf8 = Some("{}".to_owned());
    assert!(super::audit_panva_case(encrypted).is_err());
    Ok(())
}

#[test]
fn duplicate_reports_respect_scope_and_consume_the_full_document() {
    let inspect = EmbeddedDocument::has_duplicate_members;
    assert_eq!(
        inspect(br#"[{"a":1},{"a":[null,false,-1,1.25,"a"]}]"#).ok(),
        Some(false)
    );
    assert_eq!(
        inspect(br#"{"nested":[{"a":1,"\u0061":2}]}"#).ok(),
        Some(true)
    );
    assert!(inspect(br#"{"a":1,"a":2} null"#).is_err());
    assert!(inspect(br#"{"a":1,"a":[}"#).is_err());
    assert!(inspect("[".repeat(1024).as_bytes()).is_err());
}
