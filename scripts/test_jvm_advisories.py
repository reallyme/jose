# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile

from check_jvm_advisories import AdvisoryError, LOCKFILES, MAX_BYTES, findings, parse_locks, query_registry, read_locks
from publication_contract.advisories import AdvisoryReason, advisory_report, encode_queries


class AdvisoryTests(unittest.TestCase):
    def test_all_configurations_are_scanned_and_packages_are_deduplicated(self) -> None:
        queries = parse_locks(["# comment\norg.example:library:1.2.3=compile,test\nempty=runtime\n",
                              "org.example:library:1.2.3=tools\norg.example:library:2.0.0=other\n"])
        self.assertEqual(len(queries), 2)
        self.assertEqual(findings(queries, {"results": [{}, {}]}), [])

    def test_any_advisory_blocks_the_release(self) -> None:
        queries = parse_locks(["org.example:library:1.2.3=tools\n"])
        result = findings(queries, {"results": [{"vulns": [{"id": "GHSA-1234-abcd-5678"}]}]})
        self.assertEqual(result[0]["advisories"], ["GHSA-1234-abcd-5678"])

    def test_plugin_classpaths_are_mandatory_audit_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in LOCKFILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("org.example:library:1.2.3=classpath\n")
            self.assertEqual(len(read_locks(root)), len(LOCKFILES))
            (root / "packages/kotlin-android/buildscript-gradle.lockfile").unlink()
            with self.assertRaises(AdvisoryError):
                read_locks(root)

    def test_invalid_and_empty_locks_fail_closed(self) -> None:
        for source in ["", "# comment\nempty=classpath\n", "invalid", "org:module:1.0.0=", "../private:module:1=tools"]:
            with self.assertRaises(AdvisoryError):
                parse_locks([source])

    def test_one_empty_graph_cannot_hide_behind_other_valid_locks(self) -> None:
        with self.assertRaises(AdvisoryError):
            parse_locks(["org.example:library:1.2.3=classpath\n", "# empty\n"])

    def test_malformed_and_incomplete_responses_fail_closed(self) -> None:
        queries = parse_locks(["org.example:library:1.2.3=tools\n"])
        for result in [None, {}, {"results": []}, {"results": [None]},
                       {"results": [{"vulns": None}]}, {"results": [{"vulns": [{"id": "raw input\n"}]}]},
                       {"results": [{"error": "unavailable"}]},
                       {"results": [{"next_page_token": "more"}]}]:
            with self.assertRaises(AdvisoryError):
                findings(queries, result)

    def test_wire_output_preserves_coordinates_and_advisories(self) -> None:
        queries = parse_locks(["org.example:library:1.2.3=tools\n"])
        package = '{"ecosystem": "Maven", "name": "org.example:library"}'
        self.assertEqual(encode_queries(queries), ('{"queries": [{"package": ' + package +
                                                    ', "version": "1.2.3"}]}').encode())
        affected = findings(queries, {"results": [{"vulns": [{"id": "GHSA-1234-abcd-5678"}]}]})
        self.assertEqual(advisory_report(affected), '{"reason": "jvm-advisory-vulnerable-dependency", '
                         '"dependencies": [{"package": ' + package +
                         ', "version": "1.2.3", "advisories": ["GHSA-1234-abcd-5678"]}]}')

    def test_duplicate_or_invalid_response_bytes_cannot_certify_coverage(self) -> None:
        queries = parse_locks(["org.example:library:1.2.3=tools\n"])
        with patch("urllib.request.urlopen") as request:
            read = request.return_value.__enter__.return_value.read
            for payload in (b'{"results":[],"results":[{}]}', b'{"results":[{"vulns":[{}],"vulns":[]}]}',
                            b"[" * 5000, b"\xff", b" " * (MAX_BYTES + 1)):
                read.return_value = payload
                with self.assertRaises(AdvisoryError) as failure:
                    query_registry(queries)
                self.assertEqual(failure.exception.reason, AdvisoryReason.RESPONSE)
            read.return_value = b'{"results":[{"nextPageToken":""}]}'
            self.assertEqual(findings(queries, query_registry(queries)), [])
            read.assert_called_with(MAX_BYTES + 1)

    def test_partial_results_and_ambiguous_pagination_are_rejected(self) -> None:
        queries = parse_locks(["org.example:library:1.2.3=tools\n"])
        invalid = [{"error": "denied", "results": [{}]}, {"errors": [], "results": [{}]}]
        for item in [{"nextPageToken": False}, {"next_page_token": None}, {"next_page_token": "", "nextPageToken": ""},
                     {"nextPageToken": "more"}, {"vulnerabilities": []}, {"vulns": [{"id": "GHSA-1234", "modified": 1}]}]:
            invalid.append({"results": [item]})
        for response in invalid:
            with self.assertRaises(AdvisoryError):
                findings(queries, response)
