// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::{core::Algorithm, dispatch::generate_keypair, jwk::Jwk};
use reallyme_jose::jwt::{
    algorithm_from_jwt_alg, decode_verify_jwt_signature_only, encode_signed_jwt, JwtError,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[test]
fn rfc9964_jwt_uses_the_bound_algorithm_and_exact_signature_width() {
    let claims = super::support::base_claims_json();
    for (algorithm, name, width) in [
        (Algorithm::MlDsa44, "ML-DSA-44", 2_420),
        (Algorithm::MlDsa65, "ML-DSA-65", 3_309),
        (Algorithm::MlDsa87, "ML-DSA-87", 4_627),
    ] {
        let (public, private) = generate_keypair(algorithm).expect("signing key");
        let (wrong_public, _) = generate_keypair(algorithm).expect("different signing key");
        let jwk = |key| {
            Jwk::deserialize(&json!({"kty": "AKP", "alg": name, "pub": bytes_to_base64url(key)}))
                .expect("public AKP")
        };
        let bound = jwk(public.as_slice());
        let compact = encode_signed_jwt(&claims, &bound, &private).expect("ML-DSA JWT");
        assert_eq!(
            decode_verify_jwt_signature_only::<Value>(&compact, &bound, &public)
                .expect("verified JWT"),
            claims
        );
        let (prefix, signature) = compact.rsplit_once('.').expect("compact signature");
        let mut bytes = base64url_to_bytes(signature).expect("JOSE signature bytes");
        assert_eq!(bytes.len(), width);
        bytes.pop().expect("nonempty signature");
        let short = format!("{prefix}.{}", bytes_to_base64url(&bytes));
        for (token, jwk, key) in [
            (&short, &bound, public.as_slice()),
            (
                &compact,
                &jwk(wrong_public.as_slice()),
                wrong_public.as_slice(),
            ),
        ] {
            assert!(matches!(
                decode_verify_jwt_signature_only::<Value>(token, jwk, key),
                Err(JwtError::InvalidSignature)
            ));
        }
    }
}

#[test]
fn every_fips_205_parameter_set_signs_and_verifies_a_jwt() {
    let claims = super::support::base_claims_json();
    for (algorithm, name, width) in [
        (Algorithm::SlhDsaSha2_128s, "SLH-DSA-SHA2-128s", 7_856),
        (Algorithm::SlhDsaSha2_128f, "SLH-DSA-SHA2-128f", 17_088),
        (Algorithm::SlhDsaSha2_192s, "SLH-DSA-SHA2-192s", 16_224),
        (Algorithm::SlhDsaSha2_192f, "SLH-DSA-SHA2-192f", 35_664),
        (Algorithm::SlhDsaSha2_256s, "SLH-DSA-SHA2-256s", 29_792),
        (Algorithm::SlhDsaSha2_256f, "SLH-DSA-SHA2-256f", 49_856),
        (Algorithm::SlhDsaShake128s, "SLH-DSA-SHAKE-128s", 7_856),
        (Algorithm::SlhDsaShake128f, "SLH-DSA-SHAKE-128f", 17_088),
        (Algorithm::SlhDsaShake192s, "SLH-DSA-SHAKE-192s", 16_224),
        (Algorithm::SlhDsaShake192f, "SLH-DSA-SHAKE-192f", 35_664),
        (Algorithm::SlhDsaShake256s, "SLH-DSA-SHAKE-256s", 29_792),
        (Algorithm::SlhDsaShake256f, "SLH-DSA-SHAKE-256f", 49_856),
    ] {
        assert_eq!(algorithm_from_jwt_alg(name).expect("FIPS suite"), algorithm);
        let (public, private) = generate_keypair(algorithm).expect("signing key");
        let jwk = |label| {
            Jwk::deserialize(
                &json!({"kty": "AKP", "alg": label, "pub": bytes_to_base64url(&public)}),
            )
            .expect("public AKP")
        };
        let bound = jwk(name);
        let compact = encode_signed_jwt(&claims, &bound, &private).expect("SLH-DSA JWT");
        assert_eq!(
            decode_verify_jwt_signature_only::<Value>(&compact, &bound, &public)
                .expect("verified JWT"),
            claims
        );
        let (prefix, signature) = compact.rsplit_once('.').expect("compact signature");
        let mut signature = base64url_to_bytes(signature).expect("JOSE signature bytes");
        assert_eq!(signature.len(), width);
        signature.pop().expect("nonempty signature");
        let shorter = format!("{prefix}.{}", bytes_to_base64url(&signature));
        assert!(matches!(
            decode_verify_jwt_signature_only::<Value>(&shorter, &bound, &public),
            Err(JwtError::InvalidSignature)
        ));
        let other_name = if name.contains("SHA2") {
            name.replace("SHA2", "SHAKE")
        } else {
            name.replace("SHAKE", "SHA2")
        };
        assert!(matches!(
            decode_verify_jwt_signature_only::<Value>(&compact, &jwk(other_name.as_str()), &public),
            Err(JwtError::AlgorithmMismatch)
        ));
    }
}
