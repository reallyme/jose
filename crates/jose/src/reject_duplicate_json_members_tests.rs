// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::decode_unique_json;
use serde::de::IgnoredAny;

#[test]
fn typed_reader_cannot_ignore_ambiguous_nested_members() {
    assert!(decode_unique_json::<IgnoredAny>(br#"[{"a":1},{"a":2}]"#).is_ok());
    for invalid in [
        br#"{"extra":[{"a":1,"\u0061":2}]}"#.as_slice(),
        b"{}{}",
        b"{",
    ] {
        assert!(decode_unique_json::<IgnoredAny>(invalid).is_err());
    }
    assert!(decode_unique_json::<u32>(b"false").is_err());
}
