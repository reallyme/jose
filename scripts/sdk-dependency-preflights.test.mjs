// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";
import { decodeCiEvent, decodeCiJobs, decodeCiRunPages } from "./publication_contract/records.mjs";
import { hasDependencyUpdateEvidence, qualifyingPushRun, waitForIndexedCiRun } from "./plan-sdk-preflights.mjs";

const repository = "reallyme/jose";
const sha = "1".repeat(40);
const otherSha = "2".repeat(40);
const run = { id: 123, attempt: 2, sha };
const githubEvent = {
  action: "completed",
  repository: { full_name: repository, private: false, default_branch: "main" },
  workflow_run: {
    id: run.id, run_attempt: run.attempt, head_sha: sha, head_repository: { full_name: repository },
    event: "push", head_branch: "main", status: "completed", conclusion: "success", path: ".github/workflows/ci.yml",
  },
};

test("only successful CI on a push to public ReallyMe JOSE main can qualify", () => {
  assert.deepEqual(qualifyingPushRun(githubEvent), run);
  for (const overrides of [
    { event: "pull_request" }, { event: "workflow_dispatch" }, { conclusion: "failure" }, { status: "in_progress" },
    { head_branch: "topic" }, { path: ".github/workflows/other.yml" }, { head_repository: { full_name: "someone/jose" } },
    { head_sha: "main" }, { run_attempt: 0 }, { id: "123" },
  ]) {
    assert.equal(qualifyingPushRun({ ...githubEvent, workflow_run: { ...githubEvent.workflow_run, ...overrides } }), null);
  }
  assert.equal(qualifyingPushRun({ ...githubEvent, repository: { ...githubEvent.repository, private: true } }), null);
  assert.equal(qualifyingPushRun({ ...githubEvent, action: "requested" }), null);
});

test("requires the source-bound Required CI gate and successful Rust lock marker", () => {
  const common = { run_id: run.id, head_sha: sha, status: "completed", conclusion: "success" };
  const gate = { ...common, name: "Required CI" };
  const marker = { name: "Require SDK dependency preflights", status: "completed", conclusion: "success" };
  const rust = { ...common, name: "code / Verify Rust, WASM and TypeScript", steps: [marker] };
  assert.equal(hasDependencyUpdateEvidence([gate, rust], run), true);
  for (const jobs of [
    [rust], [gate], [gate, gate, rust], [gate, { ...rust, head_sha: otherSha }],
    [{ ...gate, run_id: 456 }, rust], [gate, { ...rust, conclusion: "failure" }],
    [gate, { ...rust, steps: [{ ...marker, conclusion: "skipped" }] }],
    [gate, { ...rust, steps: [marker, marker] }],
  ]) {
    assert.equal(hasDependencyUpdateEvidence(jobs, run), false);
  }
});

test("waits for the exact successful CI attempt to appear in the release evidence index", async () => {
  const candidate = githubEvent.workflow_run;
  const responses = [
    [{ workflow_runs: [] }],
    [{ workflow_runs: [{ ...candidate, run_attempt: 1 }, { ...candidate, head_sha: otherSha }] }],
    [{ workflow_runs: [candidate] }],
  ];
  const pauses = [];
  await waitForIndexedCiRun(run, () => responses.shift(), {
    attempts: 3, pause: async (milliseconds) => { pauses.push(milliseconds); },
  });
  assert.equal(responses.length, 0);
  assert.deepEqual(pauses, [60_000, 60_000]);
});

test("fails closed if the release evidence index remains empty or is malformed", async () => {
  const options = { attempts: 1, pause: async () => assert.fail("unexpected delay") };
  await assert.rejects(waitForIndexedCiRun(run, () => [{ workflow_runs: [] }], options), {
    message: "ci-run-not-indexed",
  });
  await assert.rejects(waitForIndexedCiRun(run, () => [{}], options), {
    message: "incomplete-ci-run-index",
  });
});

test("the Rust CI marker compares the workspace lock across the push range", (t) => {
  const source = readFileSync(new URL("../.github/workflows/rust-ci.yml", import.meta.url), "utf8");
  const step = /^      - name: Check merged Rust dependency changes\n[\s\S]*?^        run: \|\n((?:^ {10}[^\n]*\n|^\n)+)/mu.exec(source)?.[1];
  assert.ok(step);
  const directory = mkdtempSync(join(tmpdir(), "jose-sdk-preflight-trees-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")));
  const git = (args, input) => execFileSync("git", args, { cwd: directory, env, input, encoding: "utf8" }).trim();
  git(["init", "--quiet", "--object-format=sha1"]);
  const blob = (data) => git(["hash-object", "-w", "--stdin"], data);
  const tree = (lock, readme) => git(["mktree"], `100644 blob ${lock}\tCargo.lock\n100644 blob ${readme}\tREADME.md\n`);
  const earlierLock = blob("Earlier dependency graph\n");
  const nextLock = blob("Refreshed dependency graph\n");
  const readme = blob("Original text\n");
  const laterReadme = blob("Edited text\n");
  const before = tree(earlierLock, readme);
  const later = tree(nextLock, laterReadme);
  const docsOnly = tree(earlierLock, laterReadme);
  for (const [base, head, output] of [[before, later, "needed=true\n"], [before, docsOnly, ""]]) {
    const outputPath = join(directory, "outputs");
    writeFileSync(outputPath, "");
    execFileSync("bash", ["-c", step.replace(/^ {10}/gmu, "")], {
      cwd: directory, env: { ...env, BASE_SHA: base, GITHUB_SHA: head, GITHUB_OUTPUT: outputPath },
    });
    assert.equal(readFileSync(outputPath, "utf8"), output);
  }
});

const workflow = readFileSync(new URL("../.github/workflows/sdk-dependency-preflights.yml", import.meta.url), "utf8");
const dispatchStep = /^      - name: Dispatch the exact release candidate\n[\s\S]*?^        run: \|\n((?:^ {10}[^\n]*\n|^\n)+)/mu.exec(workflow)?.[1];
assert.ok(dispatchStep);
const dispatchScript = dispatchStep.replace(/^ {10}/gmu, "");

function runDispatch(t, env) {
  const directory = mkdtempSync(join(tmpdir(), "jose-sdk-preflight-test-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const callsPath = join(directory, "dispatches");
  writeFileSync(callsPath, "");
  writeFileSync(join(directory, "gh"), `#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == api ]]; then
  for argument in "$@"; do
    case "$argument" in
      */git/ref/heads/main) printf '%s\\n' "$FIXTURE_MAIN"; exit 0 ;;
      */actions/workflows/*) printf '%s\\n' "$FIXTURE_RUNS"; exit 0 ;;
    esac
  done
  exit 2
elif [[ "$1 $2" == 'workflow run' ]]; then
  printf '%s\\n' "$*" >> "$FIXTURE_DISPATCHES"
else
  exit 2
fi
`, { mode: 0o700 });

  const result = spawnSync("bash", ["-c", dispatchScript], {
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${directory}${delimiter}${process.env.PATH}`,
      GITHUB_REPOSITORY: repository, SOURCE_SHA: sha, RELEASE_VERSION: "0.8.2",
      PREFLIGHT_CHANNEL: "swift", PREFLIGHT_WORKFLOW: "swift-package-preflight.yml",
      FIXTURE_RUNS: '[{"workflow_runs":[]}]', FIXTURE_MAIN: sha, FIXTURE_DISPATCHES: callsPath,
      ...env,
    },
  });
  return { result, dispatches: readFileSync(callsPath, "utf8") };
}

test("dispatches the existing preflights with the exact checked version and SHA", (t) => {
  for (const [channel, target] of [
    ["swift", "swift-package-preflight.yml"], ["maven", "kotlin-android-package-preflight.yml"], ["npm", "npm-package-preflight.yml"],
  ]) {
    const { result, dispatches } = runDispatch(t, { PREFLIGHT_CHANNEL: channel, PREFLIGHT_WORKFLOW: target });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(dispatches, `workflow run ${target} --repo github.com/reallyme/jose --ref main -f version=0.8.2 -f source_sha=${sha}\n`);
  }
});

test("handles duplicates and refuses stale candidates or privileged targets", (t) => {
  const displayTitle = `Preflight swift 0.8.2 ${sha}`;
  const existing = (status, conclusion) => JSON.stringify([{ workflow_runs: [{ display_title: displayTitle, status, conclusion }] }]);
  for (const env of [
    { FIXTURE_MAIN: otherSha },
    { FIXTURE_RUNS: existing("in_progress", null) }, { FIXTURE_RUNS: existing("completed", "success") },
  ]) {
    const { result, dispatches } = runDispatch(t, env);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(dispatches, "");
  }
  const retry = runDispatch(t, { FIXTURE_RUNS: existing("completed", "failure") });
  assert.equal(retry.result.status, 0, retry.result.stderr);
  assert.match(retry.dispatches, /^workflow run swift-package-preflight\.yml/u);

  for (const env of [{ SOURCE_SHA: "main" }, { PREFLIGHT_WORKFLOW: "swift-package-release.yml" }, { FIXTURE_RUNS: "{}" }]) {
    const { result, dispatches } = runDispatch(t, env);
    assert.ok(Number.isInteger(result.status) && result.status !== 0, result.stderr);
    assert.equal(dispatches, "");
  }
});

test("CI projections preserve exact run identity and reject malformed evidence", () => {
  const event = { ...githubEvent, sender: { login: "fixture" } };
  assert.deepEqual(qualifyingPushRun(decodeCiEvent(Buffer.from(JSON.stringify(event)))), run);
  for (const change of [{ id: 2 ** 53 }, { head_sha: 1 }, { run_attempt: -1 }, { head_repository: null }]) {
    const invalid = { ...event, workflow_run: { ...event.workflow_run, ...change } };
    assert.throws(() => decodeCiEvent(Buffer.from(JSON.stringify(invalid))), TypeError);
  }
  assert.throws(() => decodeCiEvent(Buffer.from([0xff])), TypeError);
  const pages = [{ workflow_runs: [] }, { workflow_runs: [event.workflow_run] }];
  assert.deepEqual(decodeCiRunPages(JSON.stringify(pages)), pages);
  for (const input of [[], {}, [null], [{ workflow_runs: true }], [{ workflow_runs: [null] }]]) {
    assert.throws(() => decodeCiRunPages(JSON.stringify(input)), TypeError);
  }
  const job = { name: "Required CI", status: "completed", conclusion: "success", run_id: run.id, head_sha: sha };
  const response = { total_count: 1, jobs: [job] };
  assert.deepEqual(decodeCiJobs(JSON.stringify(response)), response);
  for (const input of [
    { ...response, total_count: "1" }, { ...response, jobs: [{ ...job, steps: [null] }] },
    { ...response, jobs: [{ ...job, run_id: 2 ** 53 }] },
  ]) assert.throws(() => decodeCiJobs(JSON.stringify(input)), TypeError);
});
