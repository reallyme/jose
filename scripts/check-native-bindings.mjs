// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

const functionDeclaration = "^pub\\s+(?:(?:const|async|unsafe)\\s+)*(?:extern\\s+\"[^\"]+\"\\s+)?fn\\s+";
const identityPattern = "([a-z0-9_/]+\\.rs)#(\\w+)";
const withoutComments = (source) => source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, "");

// Rust resolves generated declarations in the including module. Strip comments
// first so a disabled include cannot establish a public schema binding.
function nativeModules(sources) {
  const modules = new Map();
  const projections = new Map();
  for (const [path, source] of sources) {
    const target = /\.(?:[A-Z]\w*|reader)\.rs$/u.test(path) ? projections : modules;
    target.set(path, withoutComments(source));
  }
  for (const [path, source] of modules) {
    const directory = path.slice(0, path.lastIndexOf("/") + 1);
    const expanded = source.replace(/^include!\("([a-z0-9_]+\.(?:[A-Z]\w*|reader)\.rs)"\);$/gmu, (_, name) => {
      const target = directory + name;
      const contents = projections.get(target);
      if (!contents?.trim() || !projections.delete(target)) throw new TypeError("missing or reused native projection");
      return contents;
    });
    modules.set(path, expanded);
  }
  if (projections.size !== 0) throw new TypeError("unreferenced native projection");
  return modules;
}

export function assertNativeBindings({ schema, messages, enumNames, sources, failures, errorTests, failureBindings }) {
  const code = nativeModules(sources);
  const bindings = (kind) => [...schema.matchAll(new RegExp(`// Rust ${kind}: ${identityPattern}`, "gu"))];
  const identities = (matches) => new Set(matches.map((match) => `${match[1]}#${match[2]}`));
  const adapters = identities(bindings("adapter"));
  const capabilities = identities(bindings("capability"));
  const views = identities(bindings("view"));
  const constants = new Map([...schema.matchAll(new RegExp(`// Rust constant: ${identityPattern} = (\\w+)`, "gu"))]
    .map((match) => [`${match[1]}#${match[2]}`, match[3]]));
  const fieldAliases = new Map([...schema.matchAll(new RegExp(`// Rust field: ${identityPattern}\\.(\\w+) = (\\w+)`, "gu"))]
    .map((match) => [`${match[1]}#${match[2]}.${match[3]}`, match[4]]));
  for (const identity of adapters) {
    const [path, name] = identity.split("#");
    if (!new RegExp(`${functionDeclaration}${name}\\b`, "mu").test(code.get(path) ?? "")) {
      throw new TypeError("schema adapter does not exist");
    }
  }
  for (const identity of [...capabilities, ...views]) {
    const [path, name] = identity.split("#");
    const source = code.get(path) ?? "";
    const declared = new RegExp(`^pub (?:struct|enum|trait|type) ${name}\\b`, "mu").test(source);
    const reexported = [...source.matchAll(/^pub use ([\s\S]*?);/gmu)]
      .some((match) => new RegExp(`\\b${name}\\b`, "u").test(match[1]));
    if (!declared && !reexported) throw new TypeError("schema native value or capability does not exist");
  }
  for (const [identity, value] of constants) {
    const [path, name] = identity.split("#");
    const definition = new RegExp(`^pub const ${name}\\s*:[^;=]+=(.*?);`, "msu").exec(code.get(path) ?? "");
    if (definition?.[1].replace(/\s+/gu, "") !== `reallyme_jose_proto::generated::contract_values::${value}` ||
        !new RegExp(`JOSE_(?:CONTRACT|JWT_POLICY)_LIMIT_${value}\\s*=`, "u").test(schema)) {
      throw new TypeError("public native limit must derive exactly from its schema constant");
    }
  }

  const schemaFields = new Map(messages.map(({ name, body }) => [name,
    new Set([...body.matchAll(/^\s*(?:(?:optional|repeated)\s+)?\w+\s+(\w+)\s*=/gmu)].map((match) => match[1])),
  ]));
  const viewFields = new Map();
  const oneofViews = new Set();
  const nativeCode = [...code.values()].join("\n");
  for (const match of schema.matchAll(new RegExp(`// Rust oneof view: ${identityPattern} = (\\w+)`, "gu"))) {
    const identity = `${match[1]}#${match[2]}`;
    const owner = messages.find(({ start }) => start > match.index);
    const oneof = owner?.body.match(new RegExp(`oneof ${match[3]} \\{([^}]+)\\}`, "u"))?.[1];
    const declaration = code.get(match[1])?.match(new RegExp(`^pub enum ${match[2]}(?:<[^>]+>)? \\{([\\s\\S]*?)^\\}`, "mu"))?.[1];
    if (!views.has(identity) || oneof === undefined || declaration === undefined) {
      throw new TypeError("native oneof view lacks a schema owner");
    }
    const expected = [...oneof.matchAll(/^\s*(\w+)\s+(\w+)\s*=/gmu)];
    const actual = [...declaration.matchAll(/^ {4}(\w+)\s*\{([^}]+)\}/gmu)];
    if (expected.length === 0 || actual.length !== expected.length) {
      throw new TypeError("native oneof view variants differ from the schema");
    }
    for (const [, type, field] of expected) {
      const name = field.split("_").map((part) => part[0].toUpperCase() + part.slice(1)).join("");
      const variant = actual.find((entry) => entry[1] === name);
      const fields = variant === undefined ? [] : [...variant[2].matchAll(/\b(\w+)\s*:/gu)].map((entry) => entry[1]).sort();
      if (JSON.stringify(fields) !== JSON.stringify([...(schemaFields.get(type) ?? [])].sort())) {
        throw new TypeError("native oneof view fields differ from the schema");
      }
    }
    const conversions = [...nativeCode.matchAll(new RegExp(`impl(?:<[^>]+>)?\\s+TryFrom<&(?:'\\w+\\s+)?${owner.name}>\\s+for\\s+${match[2]}(?:<[^>]+>)?\\s*\\{`, "gu"))];
    if (conversions.length !== 1) throw new TypeError("native oneof view requires one total schema conversion");
    oneofViews.add(identity);
  }
  for (const match of bindings("view")) {
    const owner = messages.find(({ start, end }) => match.index >= start && match.index < end)
      ?? messages.find(({ start }) => start > match.index);
    if (owner === undefined) throw new TypeError("native view lacks a schema owner");
    const identity = `${match[1]}#${match[2]}`;
    viewFields.set(identity, new Set([...(viewFields.get(identity) ?? []), ...schemaFields.get(owner.name)]));
  }
  const checkedFields = new Set();
  for (const [, name] of schema.matchAll(/\/\/ Rust selector: (\w+); (?:public|crate);/gu)) {
    const expected = [...schema.matchAll(new RegExp(`// Rust variant: ${name}\\.(\\w+)`, "gu"))].map((match) => match[1]).sort();
    const declarations = [...nativeCode.matchAll(new RegExp(`pub(?:\\(crate\\))? enum ${name} \\{([^}]+)\\}`, "gu"))];
    const actual = declarations.length === 1 ? [...declarations[0][1].matchAll(/^\s*(\w+),/gmu)].map((match) => match[1]).sort() : [];
    if (expected.length === 0 || JSON.stringify(actual) !== JSON.stringify(expected)) {
      throw new TypeError("native selector variants differ from the schema profile");
    }
    if (!new RegExp(`impl From<${name}> for `, "u").test(nativeCode)) throw new TypeError("native selector lacks a total reverse mapping");
  }
  for (const [path, source] of code) {
    if (/(?:^|\/)(?:tests(?:\/|\.rs$)|[^/]*_tests\.rs$)/u.test(path)) continue;
    for (const [, name] of source.matchAll(/^pub enum (\w+)\s*/gmu)) {
      if (/(?:Error|ErrorReason)$/u.test(name) || oneofViews.has(`${path}#${name}`)) continue;
      const conversions = [...nativeCode.matchAll(new RegExp(`\\bimpl\\s+TryFrom<([^;{]+)>\\s+for\\s+(?:\\w+::)*${name}\\s*\\{`, "gu"))];
      const input = conversions.length === 1 ? conversions[0][1].replace(/\s+/gu, "") : "";
      const schemaEnum = /^(?:\w+::)*EnumValue<((?:\w+::)*\w+)>$/u.exec(input)?.[1].split("::").at(-1);
      if (schemaEnum === undefined || !enumNames.has(schemaEnum)) {
        throw new TypeError("native enum requires one total generated-enum conversion");
      }
    }
    for (const [, name] of source.matchAll(new RegExp(`${functionDeclaration}(\\w+)`, "gmu"))) {
      if (!adapters.has(`${path}#${name}`)) throw new TypeError("public native operation lacks schema binding");
    }
    for (const [, kind, name] of source.matchAll(/^pub (struct|trait|type) (\w+)/gmu)) {
      const identity = `${path}#${name}`;
      if (!views.has(identity) && !capabilities.has(identity)) throw new TypeError("public native value or capability lacks schema binding");
      if (kind !== "struct") continue;
      const body = new RegExp(`^pub struct ${name}\\b[^;{]*\\{([\\s\\S]*?)^\\}`, "mu").exec(source)?.[1] ?? "";
      for (const [, field] of body.matchAll(/^\s*pub (\w+)\s*:/gmu)) {
        const fieldIdentity = `${identity}.${field}`;
        const target = fieldAliases.get(fieldIdentity) ?? field;
        if (!viewFields.get(identity)?.has(target)) throw new TypeError("public native field lacks schema representation");
        checkedFields.add(fieldIdentity);
      }
    }
    for (const [, name] of source.matchAll(/^pub const (\w+)\s*:/gmu)) {
      if (!constants.has(`${path}#${name}`)) throw new TypeError("public native constant lacks schema binding");
    }
    for (const [, error, body] of source.matchAll(/pub enum (\w+Error(?:Reason)?)\s*\{([\s\S]*?)^\}/gmu)) {
      for (const [, variant] of body.matchAll(/^\s*([A-Z]\w*)(?=\s*(?:[({,]|$))/gmu)) {
        const identity = new RegExp(`\\b${error}::${variant}\\b`, "u");
        if (!identity.test(failureBindings) || !identity.test(failures) || !identity.test(errorTests)) {
          throw new TypeError("native error variant lacks schema mapping or coverage");
        }
      }
    }
  }
  for (const identity of fieldAliases.keys()) {
    if (!checkedFields.has(identity)) throw new TypeError("schema native field alias does not exist");
  }
}
