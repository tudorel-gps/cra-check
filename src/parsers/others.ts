import { parse as parseToml } from "smol-toml";
import { XMLParser } from "fast-xml-parser";
import type { Component, ParseResult } from "./types";
import { hexHash, makeComponent, normalizeLicense, safeJson } from "./util";

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
const str = (v: unknown): string | undefined =>
  typeof v === "string" ? v : typeof v === "number" ? String(v) : undefined;

// ------------------------------------------------------------------ go.mod / go.sum
export function parseGoMod(file: string, content: string): ParseResult {
  const warnings: string[] = [];
  const requires: { path: string; version: string; indirect: boolean }[] = [];
  const replaces = new Map<string, { path: string; version?: string }>();
  let moduleName: string | undefined;
  let block: "require" | "replace" | null = null;
  for (const raw of content.split(/\r?\n/)) {
    const indirect = /\/\/\s*indirect/.test(raw);
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (!line) continue;
    if (line === ")") {
      block = null;
      continue;
    }
    const mod = /^module\s+(\S+)/.exec(line);
    if (mod) moduleName = mod[1].replace(/"/g, "");
    if (/^require\s*\($/.test(line)) {
      block = "require";
      continue;
    }
    if (/^replace\s*\($/.test(line)) {
      block = "replace";
      continue;
    }
    if (/^(exclude|retract|tool|godebug|ignore)\s*\($/.test(line)) {
      block = null;
      // skip until ")"
      continue;
    }
    let body: string | null = null;
    let kind: "require" | "replace" | null = null;
    if (block) {
      body = line;
      kind = block;
    } else if (/^require\s+/.test(line)) {
      body = line.replace(/^require\s+/, "");
      kind = "require";
    } else if (/^replace\s+/.test(line)) {
      body = line.replace(/^replace\s+/, "");
      kind = "replace";
    }
    if (!body || !kind) continue;
    if (kind === "require") {
      const m = /^(\S+)\s+(\S+)/.exec(body);
      if (m) requires.push({ path: m[1], version: m[2], indirect });
    } else {
      const m = /^(\S+)(?:\s+\S+)?\s*=>\s*(\S+)(?:\s+(\S+))?/.exec(body);
      if (m) replaces.set(m[1], { path: m[2], version: m[3] });
    }
  }
  const components: Component[] = [];
  for (const r of requires) {
    let path = r.path;
    let version = r.version;
    const rep = replaces.get(r.path);
    if (rep) {
      if (rep.path.startsWith(".") || rep.path.startsWith("/")) {
        warnings.push(`${r.path} is replaced by local path ${rep.path}; listed with its required version.`);
      } else if (rep.version) {
        path = rep.path;
        version = rep.version;
      }
    }
    components.push(makeComponent("golang", path, version, { direct: !r.indirect, scope: "required" }));
  }
  return {
    ecosystem: "golang",
    file,
    components,
    direct: components.filter((c) => c.direct).map((c) => c.purl),
    root: { name: moduleName },
    warnings,
  };
}

export function parseGoSum(file: string, content: string): ParseResult {
  const seen = new Map<string, Component>();
  for (const raw of content.split(/\r?\n/)) {
    const m = /^(\S+)\s+(\S+)\s+h1:/.exec(raw.trim());
    if (!m) continue;
    const [, path, ver] = m;
    if (ver.endsWith("/go.mod")) continue; // only go.mod was downloaded: not part of the build
    const key = `${path}@${ver}`;
    if (!seen.has(key)) seen.set(key, makeComponent("golang", path, ver, { scope: "required" }));
  }
  return { ecosystem: "golang", file, components: [...seen.values()], warnings: [] };
}

// ------------------------------------------------------------------ Cargo.lock
export function parseCargoLock(file: string, content: string): ParseResult {
  let doc: Json;
  try {
    doc = parseToml(content) as Json;
  } catch (e) {
    throw new Error(`${file}: invalid TOML (${(e as Error).message})`);
  }
  const pkgs = arr(doc.package).map(obj);
  const isLocal = (p: Json) => !p.source;
  const byNameVersion = new Map<string, Component>();
  const byName = new Map<string, Component[]>();
  const locals: Json[] = [];
  for (const p of pkgs) {
    const name = str(p.name);
    const version = str(p.version);
    if (!name || !version) continue;
    if (isLocal(p)) {
      locals.push(p);
      continue;
    }
    const c = makeComponent("cargo", name, version, {
      hashes: hexHash("SHA-256", str(p.checksum)),
      scope: "required",
    });
    byNameVersion.set(`${name} ${version}`, c);
    byName.set(name, [...(byName.get(name) ?? []), c]);
  }
  const resolveDep = (spec: string): Component | undefined => {
    const [n, v] = spec.split(" ");
    if (v) return byNameVersion.get(`${n} ${v}`);
    const list = byName.get(n);
    return list?.length === 1 ? list[0] : undefined;
  };
  for (const p of pkgs) {
    if (isLocal(p)) continue;
    const c = byNameVersion.get(`${str(p.name)} ${str(p.version)}`);
    if (!c) continue;
    c.dependsOn = arr(p.dependencies)
      .map((d) => resolveDep(String(d)))
      .filter((x): x is Component => Boolean(x))
      .map((x) => x.purl);
  }
  const direct = new Set<string>();
  for (const l of locals) {
    for (const d of arr(l.dependencies)) {
      const t = resolveDep(String(d));
      if (t) {
        t.direct = true;
        direct.add(t.purl);
      }
    }
  }
  return {
    ecosystem: "cargo",
    file,
    components: [...byNameVersion.values()],
    direct: [...direct],
    root: locals[0] ? { name: str(locals[0].name), version: str(locals[0].version) } : undefined,
    warnings: [],
  };
}

// ------------------------------------------------------------------ composer.lock
export function parseComposerLock(file: string, content: string): ParseResult {
  const doc = obj(safeJson(file, content));
  const byName = new Map<string, Component>();
  const rawReq = new Map<string, string[]>();
  for (const [section, scope] of [
    ["packages", "required"],
    ["packages-dev", "optional"],
  ] as const) {
    for (const p of arr(doc[section]).map(obj)) {
      const name = str(p.name)?.toLowerCase();
      const version = str(p.version)?.replace(/^v(?=\d)/, "");
      if (!name || !version) continue;
      const authors = arr(p.authors).map(obj).map((a) => str(a.name)).filter(Boolean);
      byName.set(
        name,
        makeComponent("composer", name, version, {
          group: name.split("/")[0],
          licenses: normalizeLicense(p.license),
          hashes: hexHash("SHA-1", str(obj(p.dist).shasum)),
          supplier: authors[0],
          scope,
        }),
      );
      rawReq.set(name, Object.keys(obj(p.require)).map((r) => r.toLowerCase()));
    }
  }
  for (const [n, reqs] of rawReq) {
    byName.get(n)!.dependsOn = reqs
      .filter((r) => r.includes("/"))
      .map((r) => byName.get(r)?.purl)
      .filter((x): x is string => Boolean(x));
  }
  return { ecosystem: "composer", file, components: [...byName.values()], warnings: [] };
}

// ------------------------------------------------------------------ pom.xml
export function parsePomXml(file: string, content: string): ParseResult {
  const warnings: string[] = [];
  let doc: Json;
  try {
    doc = obj(
      new XMLParser({ ignoreAttributes: true, processEntities: false, parseTagValue: false, trimValues: true }).parse(content),
    );
  } catch (e) {
    throw new Error(`${file}: invalid XML (${(e as Error).message})`);
  }
  const project = obj(doc.project);
  const parent = obj(project.parent);
  const props: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj(project.properties))) if (str(v)) props[k] = str(v)!;
  const projectVersion = str(project.version) ?? str(parent.version);
  const projectGroup = str(project.groupId) ?? str(parent.groupId);
  if (projectVersion) props["project.version"] = props["pom.version"] = projectVersion;
  if (projectGroup) props["project.groupId"] = projectGroup;
  if (str(parent.version)) props["project.parent.version"] = str(parent.version)!;
  const interp = (s?: string): string | undefined => {
    if (!s) return s;
    let out = s;
    for (let i = 0; i < 5 && out.includes("${"); i++) out = out.replace(/\$\{([^}]+)\}/g, (m, k) => props[k] ?? m);
    return out;
  };
  const managed = new Map<string, string>();
  for (const d of arr(obj(obj(project.dependencyManagement).dependencies).dependency).map(obj)) {
    const key = `${interp(str(d.groupId))}:${interp(str(d.artifactId))}`;
    const v = interp(str(d.version));
    if (v) managed.set(key, v);
  }
  const components: Component[] = [];
  for (const d of arr(obj(project.dependencies).dependency).map(obj)) {
    const g = interp(str(d.groupId));
    const a = interp(str(d.artifactId));
    if (!g || !a) continue;
    let v = interp(str(d.version)) ?? managed.get(`${g}:${a}`);
    let unresolved = false;
    if (!v || v.includes("${")) {
      warnings.push(`${g}:${a}: version not resolvable from this pom.xml (parent/BOM managed).`);
      v = v && !v.includes("${") ? v : "";
      unresolved = true;
    } else if (/^[[(]/.test(v)) {
      unresolved = true;
    }
    const scope = str(d.scope);
    components.push(
      makeComponent("maven", `${g}:${a}`, v, {
        group: g,
        scope: scope === "test" || scope === "provided" || d.optional === "true" ? "optional" : "required",
        direct: true,
        unresolved,
      }),
    );
  }
  warnings.push("pom.xml lists direct dependencies only. For the full tree, run `mvn dependency:tree` or use the CycloneDX Maven plugin.");
  return {
    ecosystem: "maven",
    file,
    components,
    direct: components.map((c) => c.purl),
    root: { name: str(project.artifactId), version: projectVersion, supplier: projectGroup },
    warnings,
  };
}

// ------------------------------------------------------------------ Gemfile.lock
const GEM_PLATFORM = /-(x86_64|x86|aarch64|arm64|arm|java|universal|x64|mingw|mswin)[\w.-]*$/;

export function parseGemfileLock(file: string, content: string): ParseResult {
  const lines = content.split(/\r?\n/);
  const byName = new Map<string, Component>();
  const rawDeps = new Map<string, string[]>();
  const direct: string[] = [];
  const checksums = new Map<string, string>();
  let section = "";
  let inSpecs = false;
  let current: string | null = null;
  const directNames: string[] = [];
  for (const line of lines) {
    if (/^\S/.test(line)) {
      section = line.trim();
      inSpecs = false;
      current = null;
      continue;
    }
    if (section === "GEM" || section === "GIT" || section === "PATH") {
      if (/^ {2}specs:/.test(line)) {
        inSpecs = true;
        continue;
      }
      if (!inSpecs) continue;
      const spec = /^ {4}(\S+) \(([^)]+)\)\s*$/.exec(line);
      if (spec) {
        const [, name, rawVersion] = spec;
        const version = rawVersion.replace(GEM_PLATFORM, "");
        current = name;
        if (section === "GEM" && !byName.has(name)) {
          byName.set(name, makeComponent("gem", name, version, { scope: "required" }));
          rawDeps.set(name, []);
        }
        continue;
      }
      const dep = /^ {6}(\S+)/.exec(line);
      if (dep && current && rawDeps.has(current)) rawDeps.get(current)!.push(dep[1]);
    } else if (section === "DEPENDENCIES") {
      const m = /^ {2}([^\s!]+)/.exec(line);
      if (m) directNames.push(m[1]);
    } else if (section === "CHECKSUMS") {
      const m = /^ {2}(\S+) \(([^)]+)\) sha256=([0-9a-f]{64})/.exec(line);
      if (m) checksums.set(m[1], m[3]);
    }
  }
  for (const [n, deps] of rawDeps) {
    const c = byName.get(n)!;
    c.dependsOn = deps.map((d) => byName.get(d)?.purl).filter((x): x is string => Boolean(x));
    const sum = checksums.get(n);
    if (sum) c.hashes = hexHash("SHA-256", sum);
  }
  for (const n of directNames) {
    const c = byName.get(n);
    if (c) {
      c.direct = true;
      direct.push(c.purl);
    }
  }
  return { ecosystem: "gem", file, components: [...byName.values()], direct, warnings: [] };
}
