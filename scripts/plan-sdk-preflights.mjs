// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { decodeCiEvent, decodeCiJobs, decodeCiRunPages } from "./publication_contract/records.mjs";
import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const repositoryName = "reallyme/jose";
const requiredCiJob = "Required CI";
const rustVerificationJob = "code / Verify Rust, WASM and TypeScript";
const dependencyMarker = "Require SDK dependency preflights";
const evidencePollIntervalMs = 60_000;
const evidenceAttempts = 31;

export function qualifyingPushRun(event) {
  const repository = event?.repository;
  const run = event?.workflow_run;
  if (event?.action !== "completed" || repository?.full_name !== repositoryName || repository.private !== false ||
      (repository.visibility !== undefined && repository.visibility !== "public") || repository.default_branch !== "main" ||
      run?.head_repository?.full_name !== repositoryName || run.path !== ".github/workflows/ci.yml" ||
      run.event !== "push" || run.head_branch !== "main" || run.status !== "completed" || run.conclusion !== "success" ||
      typeof run.head_sha !== "string" || !/^[0-9a-f]{40}$/u.test(run.head_sha) ||
      !Number.isSafeInteger(run.id) || run.id < 1 || !Number.isSafeInteger(run.run_attempt) || run.run_attempt < 1) {
    return null;
  }
  return { id: run.id, attempt: run.run_attempt, sha: run.head_sha };
}

export function hasDependencyUpdateEvidence(jobs, run) {
  function successfulJob(name) {
    const matching = jobs.filter((job) => job?.name === name);
    const [job] = matching;
    return matching.length === 1 && job.run_id === run.id && job.head_sha === run.sha &&
      job.status === "completed" && job.conclusion === "success" ? job : null;
  }

  const rust = successfulJob(rustVerificationJob);
  if (successfulJob(requiredCiJob) === null || !Array.isArray(rust?.steps)) return false;
  const markers = rust.steps.filter((step) => step?.name === dependencyMarker);
  return markers.length === 1 && markers[0].status === "completed" && markers[0].conclusion === "success";
}

export async function waitForIndexedCiRun(run, readRuns, { pause = delay, attempts = evidenceAttempts } = {}) {
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const pages = readRuns();
    if (!Array.isArray(pages) || pages.length === 0 ||
        pages.some((page) => !Array.isArray(page?.workflow_runs))) {
      throw new PreflightPlanError("incomplete-ci-run-index");
    }
    if (pages.some(({ workflow_runs }) => workflow_runs.some((candidate) =>
      candidate?.id === run.id && candidate.run_attempt === run.attempt && candidate.head_sha === run.sha &&
      candidate.head_repository?.full_name === repositoryName && candidate.path === ".github/workflows/ci.yml" &&
      candidate.event === "push" && candidate.head_branch === "main" &&
      candidate.status === "completed" && candidate.conclusion === "success"))) return;
    if (attempt < attempts) await pause(evidencePollIntervalMs);
  }
  throw new PreflightPlanError("ci-run-not-indexed");
}

async function plan() {
  if (process.env.GITHUB_REPOSITORY !== repositoryName || process.env.GITHUB_EVENT_NAME !== "workflow_run") {
    throw new PreflightPlanError("unexpected-workflow-context");
  }
  const event = decodeCiEvent(readFileSync(process.env.GITHUB_EVENT_PATH));
  const run = qualifyingPushRun(event);
  if (run === null) throw new PreflightPlanError("invalid-ci-trigger");
  const commandOptions = { encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "ignore"] };
  if (execFileSync("git", ["rev-parse", "--verify", "HEAD"], commandOptions).trim() !== run.sha) {
    throw new PreflightPlanError("source-checkout-mismatch");
  }
  // Read the exact CI attempt. The marker was emitted by a read-only job on
  // main after testing the source. No artifacts or PR inputs cross this gate.
  const endpoint = `repos/${repositoryName}/actions/runs/${run.id}/attempts/${run.attempt}/jobs?per_page=100`;
  const response = decodeCiJobs(execFileSync("gh", ["api", "--hostname", "github.com", endpoint], commandOptions));
  if (!Array.isArray(response?.jobs) || response.total_count !== response.jobs.length) {
    throw new PreflightPlanError("incomplete-ci-evidence");
  }
  if (!hasDependencyUpdateEvidence(response.jobs, run)) {
    console.log("This CI attempt did not verify a merged Rust dependency update.");
    return;
  }
  const version = execFileSync(process.execPath, ["scripts/verify_sdk_release_version.mjs", "--print"], commandOptions).trim();
  // The workflow_run event can arrive before this run appears in the
  // status-filtered list that Release Readiness uses to qualify a candidate.
  const runsEndpoint = `repos/${repositoryName}/actions/workflows/ci.yml/runs?branch=main&head_sha=${run.sha}&status=success&per_page=100`;
  await waitForIndexedCiRun(run, () => decodeCiRunPages(execFileSync(
    "gh", ["api", "--hostname", "github.com", "--paginate", "--slurp", runsEndpoint], commandOptions,
  )));
  appendFileSync(process.env.GITHUB_OUTPUT, `source_sha=${run.sha}\nversion=${version}\n`);
}

class PreflightPlanError extends Error {}

if (process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    await plan();
  } catch (error) {
    const code = error instanceof PreflightPlanError ? error.message : "sdk-preflight-plan-failed";
    console.error(`SDK preflight planning failed (${code}).`);
    process.exitCode = 1;
  }
}
