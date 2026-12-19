// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";

const cTypes = new Map([
  ["u32", "uint32_t"], ["usize", "size_t"], ["i32", "rm_jose_status_t"],
  ["*const u8", "const uint8_t *"], ["*mut u8", "uint8_t *"], ["*mut usize", "size_t *"],
  ["*mut *const u8", "const uint8_t **"], ["*const JoseOwnedResponse", "const rm_jose_owned_response_t *"],
  ["*mut *mut JoseOwnedResponse", "rm_jose_owned_response_t **"],
]);
const jniTypes = new Map([["jint", "Int"], ["jlong", "Long"], ["jbyteArray", "ByteArray"]]);
const jniPrefix = "Java_me_really_jose_ReallyMeJoseNative_";
const normalize = text => text.replace(/\s+/gu, " ").replace(/\s*([(),*;:])\s*/gu, "$1");

function requireType(types, name) {
  const value = types.get(name);
  if (!value) throw new TypeError("unsupported native projection type");
  return value;
}

function checkSurface(actual, expected) {
  const declarations = actual.map(normalize).sort();
  if (JSON.stringify(declarations) !== JSON.stringify(expected.map(normalize).sort())) {
    throw new TypeError("native declarations differ from the schema");
  }
}

// These are assignments, not wrappers. The compiler checks the concrete type
// in each target crate without introducing another symbol or touching a key.
function checks(header, imports, assignments) {
  const result = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], {
    input: header + imports + "\n\n" + assignments.join("\n") + "\n", encoding: "utf8",
  });
  if (result.status !== 0 || !result.stdout) throw new TypeError("invalid native signature check");
  return result.stdout;
}

export function nativeAbi(schema, header, cHeader, kotlin) {
  const ffi = [];
  const wasm = [];
  const c = [];
  const jvm = [];
  const symbols = new Set();
  const methods = new Set();
  const block = /^((?:\/\/ ABI [^\n]+\n)+)\n(?:\/\/[^\n]*\n)*enum JoseNativeAbiVersion \{[^}]*JOSE_NATIVE_ABI_VERSION_V1 = 1;/mu.exec(schema);
  if (!block || schema.match(/^\/\/ ABI /gmu)?.length !== block[1].trim().split("\n").length) {
    throw new TypeError("missing or displaced ABI declaration");
  }
  for (const line of block[1].trim().split("\n")) {
    const declaration = /^\/\/ ABI (operation|owned_response|kotlin|wasm): (?:#\[wasm_bindgen\(js_name = (\w+)\)\] )?pub (?:const )?(unsafe )?(?:extern "(C|system)" )?fn (\w+)(<'local>)?\(([^()]*)\) -> (\w+)$/u.exec(line);
    if (!declaration) throw new TypeError("invalid ABI declaration");
    const [, module, jsName, unsafe, abi, name, lifetime, args, result] = declaration;
    if (symbols.has(name)) throw new TypeError("duplicate native symbol");
    symbols.add(name);
    if (module === "wasm") {
      if (!jsName || methods.has(jsName) || abi || unsafe || lifetime ||
          args !== "request: &Uint8Array" || result !== "Uint8Array") throw new TypeError("invalid WASM ABI");
      methods.add(jsName);
      wasm.push("const _: fn(" + args + ") -> Uint8Array = crate::operation::" + name + ";");
      continue;
    }
    if (jsName) throw new TypeError("unexpected JS name");
    if (module === "kotlin") {
      const bytes = result === "jbyteArray";
      const receiver = bytes ? "env: EnvUnowned<'local>, _receiver: JObject<'local>, request: JByteArray<'local>" :
        "_env: EnvUnowned<'_>, _receiver: JObject<'_>";
      if (abi !== "system" || unsafe || !name.startsWith(jniPrefix) || Boolean(lifetime) !== bytes || args !== receiver) {
        throw new TypeError("invalid JNI ABI");
      }
      jvm.push("external fun " + name.slice(jniPrefix.length) + "(" + (bytes ? "request: ByteArray" : "") +
        "): " + requireType(jniTypes, result));
    } else {
      if (abi !== "C" || !name.startsWith("rm_jose_") || lifetime || Boolean(unsafe) !== Boolean(args)) {
        throw new TypeError("invalid C ABI");
      }
      const parameters = args ? args.split(", ").map(parameter => {
        const field = /^(\w+): (.+)$/u.exec(parameter);
        if (!field) throw new TypeError("invalid C parameter");
        return requireType(cTypes, field[2]) + " " + field[1];
      }).join(", ") : "void";
      c.push(requireType(cTypes, result) + " " + name + "(" + parameters + ");");
    }
    ffi.push("const _: " + (lifetime ? "for<'local> " : "") + (unsafe ?? "") + 'extern "' + abi +
      '" fn(' + args + ") -> " + result + " = crate::" + module + "::" + name + ";");
  }
  const declarations = cHeader.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, "");
  const source = kotlin.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, "");
  if (!c.length || !jvm.length || !wasm.length || !/^package me\.really\.jose$/mu.test(source) ||
      !/^internal object ReallyMeJoseNative \{$/mu.test(source)) throw new TypeError("missing ABI surface");
  if (!/^typedef int32_t rm_jose_status_t;$/mu.test(declarations) ||
      !/^#define RM_JOSE_ABI_VERSION UINT32_C\(1\)$/mu.test(declarations)) {
    throw new TypeError("invalid C ABI version or status width");
  }
  checkSurface(declarations.match(/^[ \t]*(?:\w+[ \t]+)+rm_jose_\w+\s*\([^;]*\);/gmu) ?? [], c);
  checkSurface(source.match(/\bexternal fun [^\n]+/gu) ?? [], jvm);
  return new Map([
    ["crates/ffi/src/generated_contract/abi.rs", checks(header,
      "use crate::JoseOwnedResponse;\nuse jni::{objects::{JByteArray, JObject}, sys::{jbyteArray, jint, jlong}, EnvUnowned};", ffi)],
    ["crates/wasm/src/generated_contract/abi.rs", checks(header, "use js_sys::Uint8Array;", wasm)],
  ]);
}
