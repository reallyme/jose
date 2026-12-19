// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Complete claim object projected from JoseJwtClaimsParseResult.claims_json.
/// Cloning duplicates sensitive values. Each copy is cleared on drop.
#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AnyClaims(pub BTreeMap<String, JsonValue>);
