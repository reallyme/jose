// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeJoseError, ReallyMeJoseSdkErrorCode } from "./errors.js";

import type { ReallyMeJoseWasmProvider } from "./sdk-models.js";
export type { ReallyMeJoseWasmProvider } from "./sdk-models.js";

type OperationFunction = ReallyMeJoseWasmProvider["executeOperation"];

let installedProvider: ReallyMeJoseWasmProvider | undefined;
const poisonedModules = new WeakSet<object>();

const requireObject = (value: unknown): object => {
  if (typeof value !== "object" || value === null) {
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  }
  return value;
};

const cachedWasmRuntimeError: unknown = (() => {
  try {
    const wasm: unknown = Reflect.get(globalThis, "WebAssembly");
    if (typeof wasm === "object" && wasm !== null) {
      const runtimeError: unknown = Reflect.get(wasm, "RuntimeError");
      if (typeof runtimeError === "function") return runtimeError;
    }
  } catch (_error: unknown) {
    return undefined;
  }
  return undefined;
})();

const isWasmRuntimeError = (error: unknown): boolean => {
  try {
    if (
      typeof cachedWasmRuntimeError === "function" &&
      error instanceof cachedWasmRuntimeError
    ) {
      return true;
    }
    const wasm: unknown = Reflect.get(globalThis, "WebAssembly");
    if (typeof wasm === "object" && wasm !== null) {
      const runtimeError: unknown = Reflect.get(wasm, "RuntimeError");
      if (typeof runtimeError === "function" && error instanceof runtimeError) {
        return true;
      }
    }
    if (!(error instanceof Error)) return false;
    return error.name === "RuntimeError";
  } catch (_inspectionError: unknown) {
    // Fail closed if inspecting a thrown error itself throws: treat the module
    // as poisoned and never leak an untyped exception out of the provider.
    return true;
  }
};

const requireFunction = (module: object, name: string): OperationFunction => {
  let descriptor: PropertyDescriptor | undefined;
  try {
    descriptor = Object.getOwnPropertyDescriptor(module, name);
  } catch (_error: unknown) {
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  }
  if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) {
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  }
  const value: unknown = descriptor.value;
  if (typeof value !== "function") {
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  }
  return (request: Uint8Array): unknown => {
    if (poisonedModules.has(module)) {
      throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
    }
    try {
      return Reflect.apply(value, undefined, [request]);
    } catch (error: unknown) {
      if (isWasmRuntimeError(error)) {
        poisonedModules.add(module);
      }
      throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
    }
  };
};

export const createReallyMeJoseWasmProvider = (
  module: unknown,
): ReallyMeJoseWasmProvider => {
  const object = requireObject(module);
  return Object.freeze({
    executeOperation: requireFunction(object, "executeOperation"),
    executeOperationJson: requireFunction(object, "executeOperationJson"),
  });
};

export const installReallyMeJoseWasmProvider = (module: unknown): void => {
  installedProvider = createReallyMeJoseWasmProvider(module);
};

export const requireReallyMeJoseWasmProvider = (): ReallyMeJoseWasmProvider => {
  if (installedProvider === undefined) {
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_NOT_INSTALLED);
  }
  return installedProvider;
};
