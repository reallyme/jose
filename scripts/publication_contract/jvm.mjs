// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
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

function checked(value, validate) {
  if (!validate(value)) throw new TypeError("invalid JVM publication record");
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

export function decodeGradleModule(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return checked(JSON.parse(source), isGradleModule);
}
