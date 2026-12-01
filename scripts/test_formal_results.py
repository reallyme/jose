# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Proof evidence must remain complete, non-vacuous, and bounded for upload."""

import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
SOURCE_SHA = "1234567890abcdef1234567890abcdef12345678"
FILTER = ROOT / "scripts/summarize_formal_results.jq"


def report():
    return {
        "project": {"workspace_root": "/private/build/source"},
        "verification_results": {
            "summary": {"total_harnesses": 1, "executed": 1, "successful": 1, "failed": 0},
            "results": [{
                "harness_id": "owner::proof",
                "status": "Success",
                "checks": [
                    {"category": "assertion", "status": "Success", "description": "private compiler detail"},
                    {"category": "pointer_dereference", "status": "Unreachable"},
                    {"category": "cover", "status": "Satisfied"},
                ],
            }],
        },
    }


class FormalResultsTests(unittest.TestCase):
    def summarize(self, value, source_sha=SOURCE_SHA):
        return subprocess.run(
            ["jq", "--exit-status", "--arg", "source_sha", source_sha, "--from-file", str(FILTER)],
            input=json.dumps(value), capture_output=True, text=True, check=False,
        )

    def test_complete_property_counts_and_source_binding_without_compiler_paths(self):
        result = self.summarize(report())
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["sourceSha"], SOURCE_SHA)
        self.assertEqual(summary["verifiedHarnesses"], 1)
        self.assertEqual(summary["totalChecks"], 3)
        self.assertEqual(sum(item["count"] for item in summary["results"][0]["properties"]), 3)
        self.assertNotIn("private", result.stdout)
        self.assertNotIn("workspace_root", result.stdout)

    def test_harness_failure_and_every_unproved_property_status_fail_closed(self):
        for status in ["Failure", "Error", "Unknown", "Undetermined", "Covered", "Uncovered", None]:
            with self.subTest(status=status):
                value = report()
                value["verification_results"]["results"][0]["checks"][0]["status"] = status
                self.assertNotEqual(self.summarize(value).returncode, 0)
        value = report()
        value["verification_results"]["results"][0]["status"] = "Failure"
        self.assertNotEqual(self.summarize(value).returncode, 0)

    def test_cover_goals_must_exist_and_all_be_satisfied(self):
        for status in ["Unsatisfiable", "Unreachable", "Success", "Failure", None]:
            value = report()
            value["verification_results"]["results"][0]["checks"][-1]["status"] = status
            with self.subTest(status=status):
                self.assertNotEqual(self.summarize(value).returncode, 0)
        value = report()
        value["verification_results"]["results"][0]["checks"].pop()
        self.assertNotEqual(self.summarize(value).returncode, 0)

    def test_inventory_and_summary_must_agree(self):
        for key in ["total_harnesses", "executed", "successful", "failed"]:
            value = report()
            value["verification_results"]["summary"][key] += 1
            with self.subTest(key=key):
                self.assertNotEqual(self.summarize(value).returncode, 0)
        value = report()
        selected = value["verification_results"]
        selected["results"] *= 2
        selected["summary"].update(total_harnesses=2, executed=2, successful=2)
        self.assertNotEqual(self.summarize(value).returncode, 0)

    def test_missing_empty_and_oversized_fields_are_rejected(self):
        for value in [None, [], {}, {"verification_results": {}},
                      {"verification_results": {"results": []}}]:
            with self.subTest(value=value):
                self.assertNotEqual(self.summarize(value).returncode, 0)
        for field, replacement in [("harness_id", ""), ("harness_id", "x" * 513), ("checks", [])]:
            value = report()
            value["verification_results"]["results"][0][field] = replacement
            self.assertNotEqual(self.summarize(value).returncode, 0)
        for category in ["", "x" * 129, "../private", None]:
            value = report()
            value["verification_results"]["results"][0]["checks"][0]["category"] = category
            self.assertNotEqual(self.summarize(value).returncode, 0)
        self.assertNotEqual(self.summarize(report(), "invalid").returncode, 0)

    def run_script(self, temporary, invalid_second=False, large_summary=False):
        root = Path(temporary)
        fixture = root / "fixture.json"
        value = report()
        if large_summary:
            template = value["verification_results"]["results"][0]
            template["checks"] = [
                {"category": "cover", "status": "Satisfied"},
                *[{"category": "category_" + str(i), "status": "Success"} for i in range(60)],
            ]
            value["verification_results"]["results"] = [
                dict(copy.deepcopy(template), harness_id="proof" + str(i)) for i in range(256)
            ]
            value["verification_results"]["summary"].update(total_harnesses=256, executed=256, successful=256)
        fixture.write_text(json.dumps(value))
        tools = root / "bin"
        tools.mkdir()
        cargo = tools / "cargo"
        cargo.write_text("""#!/usr/bin/env python3
import json, os, pathlib, sys
if '--export-json' in sys.argv:
    target = pathlib.Path(sys.argv[sys.argv.index('--export-json') + 1])
    value = json.loads(pathlib.Path(os.environ['FORMAL_FIXTURE']).read_text())
    if os.environ.get('INVALID_SECOND') == '1' and target.name == 'verification-ffi.json':
        value['verification_results']['results'][0]['checks'][-1]['status'] = 'Unsatisfiable'
    target.write_text(json.dumps(value))
""")
        cargo.chmod(0o755)
        git = tools / "git"
        git.write_text(
            '#!/bin/sh\ncase "$*" in\n'
            '  "rev-parse --verify HEAD"|"hash-object Cargo.lock")\n'
            f"    printf '%s\\n' '{SOURCE_SHA}' ;;\n"
            '  *) exit 2 ;;\nesac\n'
        )
        git.chmod(0o755)
        environment = os.environ.copy()
        environment.update(
            PATH=str(tools) + os.pathsep + environment["PATH"],
            TMPDIR=str(root), FORMAL_FIXTURE=str(fixture),
            FORMAL_RESULTS_DIRECTORY=str(root / "upload"),
            INVALID_SECOND="1" if invalid_second else "0",
        )
        result = subprocess.run(["bash", "scripts/check-formal.sh"], cwd=ROOT,
                                env=environment, capture_output=True, text=True, check=False)
        self.assertEqual(list(root.glob("formal-raw.*")), [])
        return result, root / "upload"

    def test_script_publishes_two_valid_summaries_and_cleans_raw_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            result, upload = self.run_script(temporary)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(item.name for item in upload.iterdir()),
                             ["verification-ffi.json", "verification-jose.json"])
            for item in upload.iterdir():
                self.assertEqual(json.loads(item.read_text())["verifiedHarnesses"], 1)

    def test_failed_verification_cannot_publish_a_partial_or_raw_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            result, upload = self.run_script(temporary, invalid_second=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(upload.iterdir()), [])

    def test_oversized_summary_is_rejected_without_raising_privacy_limits(self):
        with tempfile.TemporaryDirectory() as temporary:
            result, upload = self.run_script(temporary, large_summary=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(upload.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
