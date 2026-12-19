// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::Zeroize;

use crate::JsonValue;

enum Children {
    Array(std::vec::IntoIter<JsonValue>),
    Object(serde_json::map::IntoIter),
}

impl Children {
    fn next_value(&mut self) -> Option<JsonValue> {
        match self {
            Self::Array(values) => values.next(),
            Self::Object(fields) => {
                let (mut key, value) = fields.next()?;
                key.zeroize();
                Some(value)
            }
        }
    }
}

// Callers can construct trees deeper than the parser accepts. Keep one
// iterator per open container so cleanup uses bounded call stack space
// without copying a wide object into a second work queue.
pub(crate) fn zeroize_json_value(mut value: JsonValue) {
    let mut parents = Vec::new();
    loop {
        match value {
            JsonValue::String(mut text) => text.zeroize(),
            JsonValue::Array(items) => parents.push(Children::Array(items.into_iter())),
            JsonValue::Object(fields) => parents.push(Children::Object(fields.into_iter())),
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        }
        loop {
            let Some(parent) = parents.last_mut() else {
                return;
            };
            if let Some(child) = parent.next_value() {
                value = child;
                break;
            }
            parents.pop();
        }
    }
}

#[cfg(test)]
#[path = "zeroize_json_tests.rs"]
mod tests;
