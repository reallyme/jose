// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const safeId = value => Number.isSafeInteger(value) && value >= 0;
const uint32 = value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;

const isNativeLibrary = value => object(value) &&
  Object.keys(value).length === 3 &&
  Object.hasOwn(value, "path") && text(value["path"]) &&
  Object.hasOwn(value, "sha256") && text(value["sha256"]) &&
  Object.hasOwn(value, "size") && uint32(value["size"]);

const isNativeManifest = value => object(value) &&
  Object.keys(value).length === 4 &&
  Object.hasOwn(value, "schemaVersion") && uint32(value["schemaVersion"]) &&
  Object.hasOwn(value, "package") && text(value["package"]) &&
  Object.hasOwn(value, "commitSha") && text(value["commitSha"]) &&
  Object.hasOwn(value, "entries") && (Array.isArray(value["entries"]) && value["entries"].every(isNativeLibrary));

const isGradleUpdate = value => object(value) &&
  Object.keys(value).length === 4 &&
  Object.hasOwn(value, "path") && text(value["path"]) &&
  Object.hasOwn(value, "plugin") && text(value["plugin"]) &&
  Object.hasOwn(value, "current") && text(value["current"]) &&
  Object.hasOwn(value, "latest") && text(value["latest"]);

const isGradleRelease = value => object(value) &&
  Object.hasOwn(value, "version") && text(value["version"]) &&
  Object.hasOwn(value, "current") && boolean(value["current"]) &&
  Object.hasOwn(value, "snapshot") && boolean(value["snapshot"]);

const isGradleComponent = value => object(value) &&
  Object.hasOwn(value, "group") && text(value["group"]) &&
  Object.hasOwn(value, "module") && text(value["module"]) &&
  Object.hasOwn(value, "version") && text(value["version"]);

const isGradleAttributes = value => object(value) &&
  (!Object.hasOwn(value, "org.gradle.category") || text(value["org.gradle.category"])) &&
  (!Object.hasOwn(value, "org.gradle.usage") || text(value["org.gradle.usage"]));

const isGradleVersion = value => object(value) &&
  (!Object.hasOwn(value, "requires") || text(value["requires"])) &&
  (!Object.hasOwn(value, "strictly") || text(value["strictly"])) &&
  (!Object.hasOwn(value, "prefers") || text(value["prefers"])) &&
  (!Object.hasOwn(value, "rejects") || (Array.isArray(value["rejects"]) && value["rejects"].every(text)));

const isGradleDependency = value => object(value) &&
  Object.hasOwn(value, "group") && text(value["group"]) &&
  Object.hasOwn(value, "module") && text(value["module"]) &&
  (!Object.hasOwn(value, "version") || isGradleVersion(value["version"]));

const isGradleVariant = value => object(value) &&
  (!Object.hasOwn(value, "attributes") || isGradleAttributes(value["attributes"])) &&
  (!Object.hasOwn(value, "dependencies") || (Array.isArray(value["dependencies"]) && value["dependencies"].every(isGradleDependency)));

const isGradleModule = value => object(value) &&
  Object.hasOwn(value, "component") && isGradleComponent(value["component"]) &&
  (!Object.hasOwn(value, "variants") || (Array.isArray(value["variants"]) && value["variants"].every(isGradleVariant)));

const isCiRepository = value => object(value) &&
  Object.hasOwn(value, "full_name") && text(value["full_name"]) &&
  Object.hasOwn(value, "private") && boolean(value["private"]) &&
  Object.hasOwn(value, "default_branch") && text(value["default_branch"]) &&
  (!Object.hasOwn(value, "visibility") || text(value["visibility"]));

const isCiHeadRepository = value => object(value) &&
  Object.hasOwn(value, "full_name") && text(value["full_name"]);

const isCiRun = value => object(value) &&
  Object.hasOwn(value, "id") && safeId(value["id"]) &&
  Object.hasOwn(value, "run_attempt") && uint32(value["run_attempt"]) &&
  Object.hasOwn(value, "head_sha") && text(value["head_sha"]) &&
  Object.hasOwn(value, "head_repository") && isCiHeadRepository(value["head_repository"]) &&
  Object.hasOwn(value, "path") && text(value["path"]) &&
  Object.hasOwn(value, "event") && text(value["event"]) &&
  Object.hasOwn(value, "head_branch") && text(value["head_branch"]) &&
  Object.hasOwn(value, "status") && text(value["status"]) &&
  Object.hasOwn(value, "conclusion") && text(value["conclusion"]);

const isCiEvent = value => object(value) &&
  Object.hasOwn(value, "action") && text(value["action"]) &&
  Object.hasOwn(value, "repository") && isCiRepository(value["repository"]) &&
  Object.hasOwn(value, "workflow_run") && isCiRun(value["workflow_run"]);

const isCiStep = value => object(value) &&
  Object.hasOwn(value, "name") && text(value["name"]) &&
  Object.hasOwn(value, "status") && text(value["status"]) &&
  Object.hasOwn(value, "conclusion") && text(value["conclusion"]);

const isCiJob = value => object(value) &&
  Object.hasOwn(value, "run_id") && safeId(value["run_id"]) &&
  Object.hasOwn(value, "head_sha") && text(value["head_sha"]) &&
  Object.hasOwn(value, "name") && text(value["name"]) &&
  Object.hasOwn(value, "status") && text(value["status"]) &&
  Object.hasOwn(value, "conclusion") && text(value["conclusion"]) &&
  (!Object.hasOwn(value, "steps") || (Array.isArray(value["steps"]) && value["steps"].every(isCiStep)));

const isCiJobsPage = value => object(value) &&
  Object.hasOwn(value, "total_count") && uint32(value["total_count"]) &&
  (!Object.hasOwn(value, "jobs") || (Array.isArray(value["jobs"]) && value["jobs"].every(isCiJob)));

const isCiRunsPage = value => object(value) &&
  (!Object.hasOwn(value, "workflow_runs") || (Array.isArray(value["workflow_runs"]) && value["workflow_runs"].every(isCiRun)));

const isCargoDependency = value => object(value) &&
  Object.hasOwn(value, "name") && text(value["name"]) &&
  Object.hasOwn(value, "req") && text(value["req"]) &&
  Object.hasOwn(value, "source") && (value["source"] === null || text(value["source"])) &&
  (!Object.hasOwn(value, "path") || text(value["path"])) &&
  (!Object.hasOwn(value, "package") || (value["package"] === null || text(value["package"])));

const isCargoPackage = value => object(value) &&
  Object.hasOwn(value, "name") && text(value["name"]) &&
  Object.hasOwn(value, "version") && text(value["version"]) &&
  Object.hasOwn(value, "publish") && (value["publish"] === null || (Array.isArray(value["publish"]) && value["publish"].every(text))) &&
  (!Object.hasOwn(value, "dependencies") || (Array.isArray(value["dependencies"]) && value["dependencies"].every(isCargoDependency))) &&
  (!Object.hasOwn(value, "id") || text(value["id"]));

const isCargoMetadata = value => object(value) &&
  Object.hasOwn(value, "target_directory") && text(value["target_directory"]) &&
  (!Object.hasOwn(value, "packages") || (Array.isArray(value["packages"]) && value["packages"].every(isCargoPackage))) &&
  (!Object.hasOwn(value, "workspace_members") || (Array.isArray(value["workspace_members"]) && value["workspace_members"].every(text)));

const isCrateGitRevision = value => object(value) &&
  Object.hasOwn(value, "sha1") && text(value["sha1"]) &&
  (!Object.hasOwn(value, "dirty") || boolean(value["dirty"]));

const isCrateSource = value => object(value) &&
  Object.hasOwn(value, "git") && isCrateGitRevision(value["git"]);

const isRegistryIndexEntry = value => object(value) &&
  Object.hasOwn(value, "name") && text(value["name"]) &&
  Object.hasOwn(value, "vers") && text(value["vers"]) &&
  Object.hasOwn(value, "cksum") && text(value["cksum"]) &&
  Object.hasOwn(value, "yanked") && boolean(value["yanked"]);

const isRegistryWarnings = value => object(value) &&
  (!Object.hasOwn(value, "invalid_categories") || (Array.isArray(value["invalid_categories"]) && value["invalid_categories"].every(text))) &&
  (!Object.hasOwn(value, "invalid_badges") || (Array.isArray(value["invalid_badges"]) && value["invalid_badges"].every(text))) &&
  (!Object.hasOwn(value, "other") || (Array.isArray(value["other"]) && value["other"].every(text)));

const isRegistryReply = value => object(value) &&
  (!Object.hasOwn(value, "warnings") || isRegistryWarnings(value["warnings"]));

function checked(value, validate) {
  if (!validate(value)) throw new TypeError("invalid publication record");
  return value;
}

export function encodeNativeManifest(value) {
  const encoded = JSON.stringify(checked(value, isNativeManifest), null, 2);
  checked(JSON.parse(encoded), isNativeManifest);
  return encoded + "\n";
}

export function decodeNativeManifest(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  const value = JSON.parse(source);
  // The archive must contain the exact writer format, including unique keys.
  if (encodeNativeManifest(value) !== source) throw new TypeError("noncanonical native manifest");
  return value;
}

export function encodeGradleUpdate(value) {
  return JSON.stringify(checked(value, isGradleUpdate));
}

export function decodeGradleRelease(source) {
  return checked(JSON.parse(source), isGradleRelease);
}

export function decodeCiEvent(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return checked(JSON.parse(source), isCiEvent);
}

export function decodeCiJobs(source) {
  return checked(JSON.parse(source), isCiJobsPage);
}

export function decodeCiRunPages(source) {
  const pages = JSON.parse(source);
  if (!Array.isArray(pages) || !pages.length) throw new TypeError("missing CI pages");
  for (const page of pages) checked(page, isCiRunsPage);
  return pages;
}

export function decodeCargoMetadata(source) {
  const metadata = checked(JSON.parse(source), isCargoMetadata);
  if (!metadata.packages?.length || metadata.packages.some(pkg => !Array.isArray(pkg.dependencies))) {
    throw new TypeError("incomplete Cargo metadata");
  }
  return metadata;
}

export function decodeCrateSource(source) {
  return checked(JSON.parse(source), isCrateSource);
}

export function decodeRegistryIndexEntry(line) {
  return checked(JSON.parse(line), isRegistryIndexEntry);
}

export function decodeRegistryReply(source) {
  return checked(JSON.parse(source), isRegistryReply);
}

export function decodeGradleModule(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return checked(JSON.parse(source), isGradleModule);
}
