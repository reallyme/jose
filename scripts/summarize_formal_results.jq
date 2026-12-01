# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

def require_report($condition):
  if $condition then . else error("formal-invalid-report") end;

def valid_check:
  type == "object"
  and (.category | type == "string" and test("^[A-Za-z0-9_.-]{1,128}$"))
  and (if .category == "cover" then .status == "Satisfied"
       else .status == "Success" or .status == "Unreachable" end);

# Validate the complete property inventory before reducing it. Raw exports
# repeat compiler metadata and can exceed the publication inspector's bounds.
# Counts retain every property category/status without publishing build paths.
require_report(type == "object")
| .verification_results as $verification
| require_report($verification | type == "object")
| $verification.results as $results
| require_report($results | type == "array" and length > 0 and length <= 1024)
| require_report($verification.summary.total_harnesses == ($results | length)
    and $verification.summary.executed == ($results | length)
    and $verification.summary.successful == ($results | length)
    and $verification.summary.failed == 0)
| require_report(all($results[];
    type == "object" and .status == "Success"
    and (.harness_id | type == "string" and length > 0 and length <= 512)
    and (.checks | type == "array" and length > 0)
    and all(.checks[]; valid_check)
    and ([.checks[] | select(.category == "cover")] | length > 0)))
| require_report(($results | map(.harness_id) | unique | length) == ($results | length))
| require_report($source_sha | test("^[0-9a-f]{40}$"))
| {
    schemaVersion: 1,
    sourceSha: $source_sha,
    verifiedHarnesses: ($results | length),
    totalChecks: ($results | map(.checks | length) | add),
    results: ($results | map({
      harnessId: .harness_id,
      status: .status,
      totalChecks: (.checks | length),
      properties: (.checks | group_by([.category, .status]) | map({
        category: .[0].category,
        status: .[0].status,
        count: length
      }))
    }) | sort_by(.harnessId))
  }
