// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{parse_sensitive_json, JwtError};

#[test]
fn rejects_ambiguous_members_before_building_the_map() {
    for input in [
        br#"{"a":1,"\u0061":2}"#.as_slice(),
        br#"{"a":[{"b":1,"b":2}]}"#,
        br#"{"a":1}{}"#,
    ] {
        assert!(matches!(
            parse_sensitive_json(input),
            Err(JwtError::InvalidClaims)
        ));
    }
    assert!(parse_sensitive_json(br#"[{"a":1},{"a":2}]"#).is_ok());
}
