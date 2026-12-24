import YAML from "yaml";
import type { Component, ParseResult } from "./types";
import { cleanRange, makeComponent, normalizeLicense, safeJson, sriToHashes } from "./util";
import { makePurl } from "./purl";

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

/** Resolve an npm alias ("my-eslint": "npm:eslint@^9.0.0") to the package that is really installed. */
function resolveAlias(name: string, range: string): { name: string; range: string } {
  const m = /^npm:((?:@[^/@]+\/)?[^/@]+)@(.+)$/.exec(range) ?? /^npm:(@[^/@]+\/[^/@]+|[a-z][^/@]*)$/i.exec(range);
  return m ? { name: m[1], range: m[2] ?? "" } : { name, range };
}

// ------------------------------------------------------------------ package.json
export function parsePackageJson(file: string, content: string): ParseResult {
  const pkg = obj(safeJson(file, content));
  const warnings: string[] = [];
  const components: Component[] = [];
  const direct: string[] = [];
  const add = (deps: unknown, scope: "required" | "optional") => {
    for (const [alias, rangeRaw] of Object.entries(obj(deps))) {
      const { name, range } = resolveAlias(alias, str(rangeRaw) ?? "");
      if (/^(file:|link:|workspace:|git|https?:|github:)/.test(range)) {
        warnings.push(`${name}: non-registry dependency "${range}" skipped`);
        continue;
      }
      const { version, exact } = cleanRange(range);
      const c = makeComponent("npm", name, version, { scope, direct: true, unresolved: !exact });
      components.push(c);
      direct.push(c.purl);
    }
  };
  add(pkg.dependencies, "required");
  add(pkg.optionalDependencies, "required");
  add(pkg.devDependencies, "optional");
  if (components.some((c) => c.unresolved)) {
    warnings.push("package.json only lists version ranges. Upload a lock file for exact versions.");
  }
  const author = pkg.author;
  return {
    ecosystem: "npm",
    file,
    components,
    direct,
    root: {
      name: str(pkg.name),
      version: str(pkg.version),
      licenses: normalizeLicense(pkg.license),
      supplier: typeof author === "string" ? author.replace(/<.*?>|\(.*?\)/g, "").trim() : str(obj(author).name),
    },
    warnings,
  };
}

/** Direct deps declared in a package.json (used to mark lock entries): the spec as written and the real package name. */
export function directDepsFromPackageJson(content: string): { alias: string; range: string; name: string }[] {
  try {
    const pkg = obj(JSON.parse(content));
    return [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies].flatMap((deps) =>
      Object.entries(obj(deps)).map(([alias, raw]) => {
        const range = str(raw) ?? "";
        return { alias, range, name: resolveAlias(alias, range).name };
      }),
    );
  } catch {
    return [];
  }
}

// ------------------------------------------------------------------ package-lock.json
export function parsePackageLock(file: string, content: string): ParseResult {
  const lock = obj(safeJson(file, content));
  const warnings: string[] = [];
  const packages = obj(lock.packages);
  if (Object.keys(packages).length > 0) return parseLockV2(file, lock, packages, warnings);
  if (lock.dependencies) return parseLockV1(file, lock, warnings);
  return { ecosystem: "npm", file, components: [], warnings: ["Lock file has no packages."] };
}

function nameFromPath(path: string): string {
  const idx = path.lastIndexOf("node_modules/");
  return idx >= 0 ? path.slice(idx + "node_modules/".length) : path;
}

function parseLockV2(file: string, lock: Json, packages: Json, warnings: string[]): ParseResult {
  const byPath = new Map<string, Component>();
  for (const [path, raw] of Object.entries(packages)) {
    if (path === "") continue;
    const p = obj(raw);
    if (p.link) continue; // workspace symlink
    if (!path.includes("node_modules/")) continue; // workspace package source dir
    const name = str(p.name) ?? nameFromPath(path);
    const version = str(p.version);
    if (!version) continue;
    byPath.set(
      path,
      makeComponent("npm", name, version, {
        hashes: sriToHashes(str(p.integrity)),
        licenses: normalizeLicense(p.license),
        scope: p.dev || p.devOptional ? "optional" : "required",
      }),
    );
  }
  // Resolve dependency edges using node's lookup algorithm.
  const resolve = (fromPath: string, dep: string): Component | undefined => {
    let base = fromPath;
    for (;;) {
      const candidate = base ? `${base}/node_modules/${dep}` : `node_modules/${dep}`;
      const hit = byPath.get(candidate);
      if (hit) return hit;
      if (!base) return undefined;
      const idx = base.lastIndexOf("/node_modules/");
      base = idx >= 0 ? base.slice(0, idx) : "";
    }
  };
  for (const [path, comp] of byPath) {
    const p = obj(packages[path]);
    const deps = { ...obj(p.dependencies), ...obj(p.optionalDependencies), ...obj(p.peerDependencies) };
    const edges = new Set<string>();
    for (const dep of Object.keys(deps)) {
      const target = resolve(path, dep);
      if (target && target !== comp) edges.add(target.purl);
    }
    comp.dependsOn = [...edges];
  }
  const root = obj(packages[""]);
  const direct: string[] = [];
  for (const dep of Object.keys({ ...obj(root.dependencies), ...obj(root.devDependencies), ...obj(root.optionalDependencies) })) {
    const c = byPath.get(`node_modules/${dep}`);
    if (c) {
      c.direct = true;
      direct.push(c.purl);
    }
  }
  return {
    ecosystem: "npm",
    file,
    components: [...byPath.values()],
    direct,
    root: { name: str(root.name) ?? str(lock.name), version: str(root.version) ?? str(lock.version), licenses: normalizeLicense(root.license) },
    warnings,
  };
}

function parseLockV1(file: string, lock: Json, warnings: string[]): ParseResult {
  const all: Component[] = [];
  const direct: string[] = [];
  type Scope = Map<string, Component>;
  /** Returns the scope created for `deps`, so a parent can resolve its own nested deps. */
  const walk = (deps: Json, parents: Scope[]): Scope => {
    const scope: Scope = new Map();
    const raws: [Component, Json][] = [];
    for (const [name, raw] of Object.entries(deps)) {
      const d = obj(raw);
      const rawVersion = str(d.version);
      if (!rawVersion || /^(file:|link:|git)/.test(rawVersion)) continue;
      const real = resolveAlias(name, rawVersion);
      const c = makeComponent("npm", real.name, real.range, {
        hashes: sriToHashes(str(d.integrity)),
        scope: d.dev ? "optional" : "required",
      });
      scope.set(name, c);
      all.push(c);
      raws.push([c, d]);
    }
    const chain = [scope, ...parents];
    for (const [c, d] of raws) {
      const nested = d.dependencies ? walk(obj(d.dependencies), chain) : undefined;
      const lookup = nested ? [nested, ...chain] : chain;
      const edges = new Set<string>();
      for (const req of Object.keys(obj(d.requires))) {
        const target = lookup.map((s) => s.get(req)).find(Boolean);
        if (target && target !== c) edges.add(target.purl);
      }
      c.dependsOn = [...edges];
    }
    return scope;
  };
  const top = walk(obj(lock.dependencies), []);
  warnings.push("package-lock v1: direct dependencies are taken from package.json if provided.");
  return { ecosystem: "npm", file, components: all, direct, root: { name: str(lock.name), version: str(lock.version) }, warnings, findDirect: (alias) => top.get(alias)?.purl };
}

// ------------------------------------------------------------------ yarn.lock
function splitSpec(spec: string): { name: string; range: string } {
  const s = spec.trim().replace(/^"|"$/g, "");
  const at = s.indexOf("@", 1);
  return at < 0 ? { name: s, range: "" } : { name: s.slice(0, at), range: s.slice(at + 1) };
}

export function parseYarnLock(file: string, content: string): ParseResult {
  if (/^__metadata:/m.test(content)) return parseYarnBerry(file, content);
  const warnings: string[] = [];
  const bySpec = new Map<string, Component>();
  const pendingDeps: [Component, string[]][] = [];
  const lines = content.split(/\r?\n/);
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line || line.startsWith("#") || /^\s/.test(line) || !line.endsWith(":")) {
      i++;
      continue;
    }
    const specs = line.slice(0, -1).split(/,\s*/).map((s) => s.trim().replace(/^"|"$/g, ""));
    const fields: Record<string, string> = {};
    const deps: string[] = [];
    i++;
    let inDeps = false;
    while (i < lines.length && (lines[i].startsWith("  ") || lines[i] === "")) {
      const l = lines[i];
      if (l === "") break;
      if (/^ {2}\S/.test(l)) {
        inDeps = /^ {2}(dependencies|optionalDependencies):\s*$/.test(l);
        const m = /^ {2}(\S+)\s+"?([^"]*)"?\s*$/.exec(l);
        if (m && !inDeps) fields[m[1]] = m[2];
      } else if (inDeps && /^ {4}\S/.test(l)) {
        const m = /^ {4}"?([^"\s]+)"?\s+"?([^"]*)"?\s*$/.exec(l);
        if (m) deps.push(`${m[1]}@${m[2]}`);
      }
      i++;
    }
    const spec = splitSpec(specs[0]);
    const version = fields.version;
    if (!version) continue;
    if (/^link:|^file:(?!.*\.(tgz|tar\.gz))/.test(spec.range)) {
      warnings.push(`${spec.name}: local folder "${spec.range}" skipped`);
      continue;
    }
    const { name } = resolveAlias(spec.name, spec.range);
    const c = makeComponent("npm", name, version, { hashes: sriToHashes(fields.integrity) });
    for (const s of specs) bySpec.set(s, c);
    pendingDeps.push([c, deps]);
  }
  const unique = new Map<string, Component>();
  for (const [c, deps] of pendingDeps) {
    const existing = unique.get(c.purl);
    const target = existing ?? c;
    if (!existing) unique.set(c.purl, c);
    const edges = new Set(target.dependsOn);
    for (const d of deps) {
      const hit = bySpec.get(d);
      if (hit) edges.add(hit.purl);
    }
    target.dependsOn = [...edges];
  }
  if (unique.size === 0) warnings.push("No packages found in yarn.lock.");
  return { ecosystem: "npm", file, components: [...unique.values()], warnings, findDirect: (alias, range) => bySpec.get(`${alias}@${range}`)?.purl };
}

function parseYarnBerry(file: string, content: string): ParseResult {
  const doc = obj(YAML.parse(content));
  const warnings: string[] = [];
  const bySpec = new Map<string, Component>();
  const entries: [Component, Json][] = [];
  for (const [key, raw] of Object.entries(doc)) {
    if (key === "__metadata") continue;
    const e = obj(raw);
    const resolution = str(e.resolution) ?? "";
    if (/@(workspace|link|portal|file|patch):/.test(resolution) && !resolution.includes("@npm:")) continue;
    const { name } = splitSpec(resolution || key.split(",")[0]);
    const version = str(e.version);
    if (!version || version === "0.0.0-use.local") continue;
    const c = makeComponent("npm", name, version);
    for (const spec of key.split(/,\s*/)) bySpec.set(spec.trim(), c);
    entries.push([c, e]);
  }
  const find = (name: string, range: string) => bySpec.get(`${name}@${range}`) ?? bySpec.get(`${name}@npm:${range.replace(/^npm:/, "")}`);
  const unique = new Map<string, Component>();
  for (const [c, e] of entries) {
    if (!unique.has(c.purl)) unique.set(c.purl, c);
    const target = unique.get(c.purl)!;
    const edges = new Set(target.dependsOn);
    for (const [dn, dr] of Object.entries({ ...obj(e.dependencies), ...obj(e.optionalDependencies) })) {
      const hit = find(dn, String(dr));
      if (hit) edges.add(hit.purl);
    }
    target.dependsOn = [...edges];
  }
  return { ecosystem: "npm", file, components: [...unique.values()], warnings, findDirect: (alias, range) => find(alias, range)?.purl };
}

// ------------------------------------------------------------------ pnpm-lock.yaml
function stripPeers(v: string): string {
  return v.replace(/\(.*$/, "").replace(/_.+$/, "");
}

function parsePnpmKey(key: string, lockVersion: number): { name: string; version: string } | null {
  let k = key.replace(/^\//, "");
  k = k.replace(/\(.*$/, "");
  if (lockVersion < 6) {
    // name/version, with peers after "_" that may contain "@": react-dom/18.2.0_react@18.2.0
    const m = /^(@[^/]+\/[^/]+|[^/]+)\/([^/]+)$/.exec(k);
    if (m) return { name: m[1], version: stripPeers(m[2]) };
  }
  const at = k.lastIndexOf("@");
  if (at <= 0) return null;
  return { name: k.slice(0, at), version: stripPeers(k.slice(at + 1)) };
}

export function parsePnpmLock(file: string, content: string): ParseResult {
  // Recent pnpm versions put the lock of pnpm itself in a first YAML document; the project's lock is the last one.
  const docs = YAML.parseAllDocuments(content);
  const last = docs.length ? docs[docs.length - 1] : undefined;
  const error = [...docs].flatMap((d) => d.errors)[0];
  if (error) throw new Error(`${file}: invalid YAML (${error.message})`);
  const doc = obj(last?.toJS());
  const warnings: string[] = [];
  const lockVersion = parseFloat(String(doc.lockfileVersion ?? "9"));
  const packages = obj(doc.packages);
  const snapshots = obj(doc.snapshots);
  const byNV = new Map<string, Component>();
  const key = (n: string, v: string) => `${n}@${v}`;

  for (const [k, raw] of Object.entries(packages)) {
    const parsed = parsePnpmKey(k, lockVersion);
    if (!parsed) continue;
    const p = obj(raw);
    const nv = key(parsed.name, parsed.version);
    if (byNV.has(nv)) continue;
    byNV.set(
      nv,
      makeComponent("npm", parsed.name, parsed.version, {
        hashes: sriToHashes(str(obj(p.resolution).integrity)),
        licenses: normalizeLicense(p.license),
        scope: p.dev === true ? "optional" : "required",
      }),
    );
  }
  /** A dependency value is a version, or a full package key for aliases. */
  const lookup = (name: string, v: string): Component | undefined => {
    if (!v.startsWith("/") && (/^\d/.test(v) || !v.includes("@"))) return byNV.get(key(name, stripPeers(v)));
    const pk = parsePnpmKey(v, lockVersion);
    return pk ? byNV.get(key(pk.name, pk.version)) : undefined;
  };
  const depSources = lockVersion >= 9 ? snapshots : packages;
  for (const [k, raw] of Object.entries(depSources)) {
    const parsed = parsePnpmKey(k, lockVersion);
    if (!parsed) continue;
    const c = byNV.get(key(parsed.name, parsed.version));
    if (!c) continue;
    const p = obj(raw);
    const edges = new Set(c.dependsOn);
    for (const [dn, dv] of Object.entries({ ...obj(p.dependencies), ...obj(p.optionalDependencies) })) {
      const target = lookup(dn, String(dv));
      if (target) edges.add(target.purl);
    }
    c.dependsOn = [...edges];
  }

  // Direct deps from importers (v6+) or top-level (v5)
  const direct: string[] = [];
  const importers = obj(doc.importers);
  const roots = Object.keys(importers).length ? [obj(importers["."] ?? Object.values(importers)[0])] : [doc];
  for (const r of roots) {
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
      for (const [dn, dv] of Object.entries(obj(r[section]))) {
        const v = typeof dv === "string" ? dv : str(obj(dv).version) ?? "";
        if (v.startsWith("link:")) continue;
        const c = lookup(dn, v);
        if (c) {
          c.direct = true;
          if (section === "devDependencies") c.scope = "optional";
          direct.push(c.purl);
        }
      }
    }
  }
  return { ecosystem: "npm", file, components: [...byNV.values()], direct, warnings };
}

export { makePurl };
