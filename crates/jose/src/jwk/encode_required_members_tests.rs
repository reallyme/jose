// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{encode_measured, CountBytes, JwkThumbprintErrorReason};
use std::io::{ErrorKind, Write};

#[test]
fn counting_writer_rejects_overflow_without_changing_its_count() {
    let mut counter = CountBytes(usize::MAX);
    assert!(counter
        .write(&[0])
        .is_err_and(|error| error.kind() == ErrorKind::FileTooLarge));
    assert_eq!(counter.0, usize::MAX);
}

#[test]
fn measured_output_requires_exactly_the_reserved_width() -> Result<(), JwkThumbprintErrorReason> {
    let expected = br#""abc""#;
    assert_eq!(
        encode_measured(&"abc", expected.len())?.as_slice(),
        expected
    );
    for width in [0, 4, 6] {
        assert!(matches!(
            encode_measured(&"abc", width),
            Err(JwkThumbprintErrorReason::Serialization)
        ));
    }
    assert!(matches!(
        encode_measured(&"abc", usize::MAX),
        Err(JwkThumbprintErrorReason::Allocation)
    ));
    Ok(())
}
