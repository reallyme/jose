# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Derived from the protobuf contract. Change the schema and regenerate.

from enum import Enum
import json
from typing import NotRequired, TypedDict


class AdvisoryReason(str, Enum):
    INPUT = "jvm-advisory-invalid-lockfile"
    IO = "jvm-advisory-input-unreadable"
    NETWORK = "jvm-advisory-service-unavailable"
    RESPONSE = "jvm-advisory-invalid-response"
    VULNERABLE = "jvm-advisory-vulnerable-dependency"


class AdvisoryPackage(TypedDict):
    ecosystem: str
    name: str


class AdvisoryQuery(TypedDict):
    package: AdvisoryPackage
    version: str


class AdvisoryRequest(TypedDict):
    queries: list[AdvisoryQuery]


class AdvisoryReference(TypedDict):
    id: str
    modified: NotRequired[str]


class AdvisoryResult(TypedDict):
    vulns: NotRequired[list[AdvisoryReference]]
    nextPageToken: NotRequired[str]


class AdvisoryResponse(TypedDict):
    results: list[AdvisoryResult]


class AdvisoryFinding(TypedDict):
    package: AdvisoryPackage
    version: str
    advisories: list[str]


class AdvisoryReport(TypedDict):
    reason: AdvisoryReason
    dependencies: list[AdvisoryFinding]


def encode_queries(queries: list[AdvisoryQuery]) -> bytes:
    return json.dumps(AdvisoryRequest(queries=queries)).encode("utf-8")


def advisory_report(dependencies: list[AdvisoryFinding]) -> str:
    return json.dumps(AdvisoryReport(reason=AdvisoryReason.VULNERABLE, dependencies=dependencies))


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    record: dict[str, object] = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(AdvisoryReason.RESPONSE.value)
        record[key] = value
    return record


def decode_batch(raw: bytes) -> object:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
