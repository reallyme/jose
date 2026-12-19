// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{zeroize_json_value, JsonValue};

#[test]
fn drains_deep_caller_constructed_trees_and_pending_siblings() {
    let mut value = JsonValue::String("leaf".into());
    for _ in 0..10_000 {
        let mut fields = serde_json::Map::new();
        fields.insert("child".into(), value);
        fields.insert("sibling".into(), JsonValue::String("sibling".into()));
        value = JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Object(fields),
            JsonValue::Bool(true),
        ]);
    }
    zeroize_json_value(value);
}
