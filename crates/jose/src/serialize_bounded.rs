// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Write};

use reallyme_jose_proto::SecretBytes;
use serde::Serialize;

use crate::Zeroizing;

// A caller-defined Serialize implementation may be stateful. Serialize once,
// with a wipe owner in place before the first write, including on failure.
pub(crate) fn encode<T: Serialize, E>(
    value: &T,
    limit: usize,
    too_large: E,
    invalid: E,
) -> Result<Zeroizing<Vec<u8>>, E> {
    let mut output = BoundedOutput {
        bytes: SecretBytes::default(),
        limit,
        failure: None,
    };
    let result = serde_json::to_writer(&mut output, value);
    match output.failure {
        Some(io::ErrorKind::FileTooLarge) => Err(too_large),
        Some(_) => Err(invalid),
        None => result
            .map(|()| output.bytes.into_zeroizing())
            .map_err(|_| invalid),
    }
}

struct BoundedOutput {
    bytes: SecretBytes,
    limit: usize,
    failure: Option<io::ErrorKind>,
}

impl Write for BoundedOutput {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        // A serializer can catch an I/O error. Never return a truncated
        // document as successful, even if the serializer subsequently ends.
        if let Some(kind) = self.failure {
            return Err(kind.into());
        }
        if self
            .bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|len| len > self.limit)
        {
            self.failure = Some(io::ErrorKind::FileTooLarge);
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes
            .write(chunk)
            .inspect_err(|error| self.failure = Some(error.kind()))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.bytes.flush()
    }
}

#[cfg(test)]
#[path = "serialize_bounded_tests.rs"]
mod tests;
