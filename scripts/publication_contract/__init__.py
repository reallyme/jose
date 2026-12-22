# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Derived from the protobuf contract. Change the schema and regenerate.

from __future__ import annotations

from enum import Enum
import json
from typing import TypedDict


class ReleasePayload(str, Enum):
    NPM = "npm"
    SWIFT = "swift"
    MAVEN = "maven"
    CRATES = "crates"
    NATIVE = "native"


class PrivacyReason(str, Enum):
    INPUT = "privacy-invalid-input"
    GIT = "privacy-git-failed"
    RULES = "privacy-invalid-ignore-policy"
    CONFLICT = "privacy-unmerged-index"
    IO = "privacy-io-failed"
    VIOLATION = "privacy-local-path-tracked"
    REF = "privacy-nonpublic-ref"


class PrivacyReport(TypedDict):
    reason: PrivacyReason
    findings: list[str]


class PrivacyHistoryReport(TypedDict):
    reason: PrivacyReason
    findings: dict[str, list[str]]


def _paths(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(path, str) for path in value)


def privacy_report(findings: list[str] | dict[str, list[str]]) -> str:
    record: PrivacyReport | PrivacyHistoryReport
    if isinstance(findings, dict):
        if not all(isinstance(key, str) and _paths(items) for key, items in findings.items()):
            raise ValueError(PrivacyReason.INPUT.value)
        record = PrivacyHistoryReport(reason=PrivacyReason.VIOLATION, findings=findings)
    elif _paths(findings):
        record = PrivacyReport(reason=PrivacyReason.VIOLATION, findings=findings)
    else:
        raise ValueError(PrivacyReason.INPUT.value)
    return json.dumps(record, ensure_ascii=True)


SCHEMA_PATH = "contracts/reallyme/jose/publication/v1/publication.proto"
SCHEMA_DIGEST = "004de0f43bef82ad327b4381b7b822f6e037c211d1c4b2e11de29bc5b3a18b69"
NPM_FILES = (
    "LICENSE",
    "NOTICE",
    "README.md",
    "package.json",
    "dist/boundary.d.ts",
    "dist/boundary.js",
    "dist/contract-verification.d.ts",
    "dist/contract-verification.js",
    "dist/errors.d.ts",
    "dist/errors.js",
    "dist/facade-support.d.ts",
    "dist/facade-support.js",
    "dist/facade.d.ts",
    "dist/facade.js",
    "dist/facade-shapes.d.ts",
    "dist/facade-shapes.js",
    "dist/index.d.ts",
    "dist/index.js",
    "dist/memory.d.ts",
    "dist/memory.js",
    "dist/proto.d.ts",
    "dist/proto.js",
    "dist/proto/contract-values.d.ts",
    "dist/proto/contract-values.js",
    "dist/proto/generated/reallyme/jose/v1/jose_pb.d.ts",
    "dist/proto/generated/reallyme/jose/v1/jose_pb.js",
    "dist/provider.d.ts",
    "dist/provider.js",
    "dist/sdk-models.d.ts",
    "dist/sdk-models.js",
    "dist/sign-external.d.ts",
    "dist/sign-external.js",
    "dist/signature-provider.d.ts",
    "dist/signature-provider.js",
    "dist/validate.d.ts",
    "dist/validate.js",
    "dist/wasm/LICENSE",
    "dist/wasm/reallyme_jose_wasm_bg.wasm",
    "dist/wasm/reallyme_jose_wasm.js",
    "dist/wasmModuleTypes.d.ts",
    "dist/wasmModuleTypes.js",
)
