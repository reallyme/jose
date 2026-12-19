// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

// RFC 7519 admits both representations of the repeated audience.
#[derive(Deserialize)]
#[serde(untagged)]
enum AudienceWire {
    Single(StringOrURI),
    Multiple(Vec<StringOrURI>),
}
