#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject advisories in the resolved JVM and Android dependency locks."""

from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

from publication_contract.advisories import (
    AdvisoryFinding, AdvisoryPackage, AdvisoryQuery, AdvisoryReason, AdvisoryResponse,
    AdvisoryResult, advisory_report, decode_batch, encode_queries,
)

MAX_BYTES = 4194304
MAX_PACKAGES = 1000
LOCKFILES = (
    "packages/kotlin/gradle.lockfile",
    "packages/kotlin/buildscript-gradle.lockfile",
    "packages/kotlin-android/gradle.lockfile",
    "packages/kotlin-android/buildscript-gradle.lockfile",
    "packages/kotlin-android/consumer-r8-runtime/gradle.lockfile",
)
COORDINATE = re.compile(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+\Z")
VERSION = re.compile(r"[A-Za-z0-9_.+\[\],()-]+\Z")
ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{4,127}\Z")


class AdvisoryError(Exception):
    def __init__(self, reason: AdvisoryReason) -> None:
        self.reason = reason
        super().__init__(reason.value)


def parse_locks(sources: list[str]) -> list[AdvisoryQuery]:
    packages = set()
    for source in sources:
        populated = False
        for line in source.splitlines():
            if not line or line.startswith("#") or line.startswith("empty="):
                continue
            coordinate, separator, configurations = line.partition("=")
            parts = coordinate.split(":")
            if len(parts) != 3 or not separator or not configurations:
                raise AdvisoryError(AdvisoryReason.INPUT)
            name, version = ":".join(parts[:2]), parts[2]
            if not COORDINATE.fullmatch(name) or not VERSION.fullmatch(version) or len(version) > 128:
                raise AdvisoryError(AdvisoryReason.INPUT)
            populated = True
            packages.add((name, version))
            if len(packages) > MAX_PACKAGES:
                raise AdvisoryError(AdvisoryReason.INPUT)
        if not populated:
            raise AdvisoryError(AdvisoryReason.INPUT)
    if not packages:
        raise AdvisoryError(AdvisoryReason.INPUT)
    return [AdvisoryQuery(package=AdvisoryPackage(ecosystem="Maven", name=name), version=version)
            for name, version in sorted(packages)]


def findings(queries: list[AdvisoryQuery], response: object) -> list[AdvisoryFinding]:
    # An error alongside partial results cannot establish complete coverage.
    if (not isinstance(response, dict) or response.keys() != AdvisoryResponse.__required_keys__
            or not isinstance(response.get("results"), list)):
        raise AdvisoryError(AdvisoryReason.RESPONSE)
    results = response["results"]
    if len(results) != len(queries):
        raise AdvisoryError(AdvisoryReason.RESPONSE)
    failures = []
    for query, result in zip(queries, results):
        if (not isinstance(result, dict) or result.keys() - AdvisoryResult.__optional_keys__ - {"next_page_token"}
                or ("next_page_token" in result and "nextPageToken" in result)
                or result.get("next_page_token", "") != "" or result.get("nextPageToken", "") != ""):
            raise AdvisoryError(AdvisoryReason.RESPONSE)
        vulnerabilities = result.get("vulns", [])
        if not isinstance(vulnerabilities, list):
            raise AdvisoryError(AdvisoryReason.RESPONSE)
        ids = []
        for vulnerability in vulnerabilities:
            if (not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("id"), str)
                    or not ADVISORY.fullmatch(vulnerability["id"])
                    or not isinstance(vulnerability.get("modified", ""), str)):
                raise AdvisoryError(AdvisoryReason.RESPONSE)
            ids.append(vulnerability["id"])
        if ids:
            failures.append(AdvisoryFinding(package=query["package"], version=query["version"], advisories=ids))
    return failures


def query_registry(queries: list[AdvisoryQuery]) -> object:
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=encode_queries(queries),
        headers={"Content-Type": "application/json"}, method="POST")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise AdvisoryError(AdvisoryReason.RESPONSE)
            try:
                return decode_batch(raw)
            except (UnicodeError, ValueError, RecursionError):
                raise AdvisoryError(AdvisoryReason.RESPONSE) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == 2:
                raise AdvisoryError(AdvisoryReason.NETWORK) from None
            time.sleep(2 ** attempt)
    raise AdvisoryError(AdvisoryReason.NETWORK)


def read_locks(root: Path) -> list[str]:
    try:
        sources = []
        for name in LOCKFILES:
            path = root / name
            if path.is_symlink():
                raise AdvisoryError(AdvisoryReason.INPUT)
            with path.open("rb") as source:
                data = source.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise AdvisoryError(AdvisoryReason.INPUT)
            sources.append(data.decode("utf-8"))
        return sources
    except OSError:
        raise AdvisoryError(AdvisoryReason.IO) from None
    except UnicodeError:
        raise AdvisoryError(AdvisoryReason.INPUT) from None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    try:
        queries = parse_locks(read_locks(root))
        vulnerable = findings(queries, query_registry(queries))
        if vulnerable:
            print(advisory_report(vulnerable), file=sys.stderr)
            return 1
        print(f"JVM advisory check passed: {len(queries)} locked packages, no advisories.")
        return 0
    except AdvisoryError as error:
        print(error.reason.value, file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print(AdvisoryReason.IO.value, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
