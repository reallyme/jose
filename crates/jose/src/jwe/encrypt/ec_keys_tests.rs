// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    compressed_width, ephemeral_coordinates, has_compressed_framing, uncompressed_width,
    EphemeralCurve, JweError,
};

#[test]
fn coordinates_require_exact_uncompressed_framing() -> Result<(), JweError> {
    for (curve, compressed, uncompressed) in [
        (EphemeralCurve::P256, 33, 65),
        #[cfg(feature = "native")]
        (EphemeralCurve::P384, 49, 97),
        #[cfg(feature = "native")]
        (EphemeralCurve::P521, 67, 133),
    ] {
        assert_eq!(compressed_width(curve)?, compressed);
        assert_eq!(uncompressed_width(curve)?, uncompressed);
        let mut point = vec![0; uncompressed];
        for tag in [0x00, 0x02, 0x03, 0x06, 0x07] {
            *point.first_mut().ok_or(JweError::InvalidKeyAgreementKey)? = tag;
            assert!(matches!(
                ephemeral_coordinates(&point, curve),
                Err(JweError::InvalidKeyAgreementKey)
            ));
        }
        *point.first_mut().ok_or(JweError::InvalidKeyAgreementKey)? = 0x04;
        let (x, y) = ephemeral_coordinates(&point, curve)?;
        assert_eq!(x.len(), curve.coordinate_len());
        assert_eq!(y.len(), curve.coordinate_len());
        point.push(0);
        assert!(matches!(
            ephemeral_coordinates(&point, curve),
            Err(JweError::InvalidKeyAgreementKey)
        ));
        point.truncate(compressed);
        assert!(!has_compressed_framing(&point, curve)?);
        for tag in [0x02, 0x03] {
            *point.first_mut().ok_or(JweError::InvalidKeyAgreementKey)? = tag;
            assert!(has_compressed_framing(&point, curve)?);
        }
        assert!(matches!(
            ephemeral_coordinates(&point, curve),
            Err(JweError::InvalidKeyAgreementKey)
        ));
    }
    Ok(())
}
