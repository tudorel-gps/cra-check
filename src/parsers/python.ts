import { parse as parseToml } from "smol-toml";
import type { Component, ParseResult } from "./types";
import { hexHash, makeComponent, normalizeLicense, safeJson } from "./util";
import { normalizePypiName } from "./purl";

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

// ------------------------------------------------------------------ requirements.txt
const REQ_RE = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([^\s,;]+))?/;

export function parseRequirements(file: string, content: string): ParseResult {
  const warnings: string[] = [];
  const components: Component[] = [];
  const joined = content.replace(/\\\r?\n/g, " ");
  for (const rawLine of joined.split(/\r?\n/)) {
    const hashes = [...rawLine.matchAll(/--hash[= ](sha256):([0-9a-fA-F]{64})/g)].flatMap((m) => hexHash("SHA-256", m[2]));
    const line = rawLine.replace(/(^|\s)#.*$/, "").replace(/--hash[= ]\S+/g, "").trim();
    if (!line) continue;
    if (line.startsWith("-")) {
      if (/^(-r|--requirement|-c|--constraint)\b/.test(line)) warnings.push(`Included file not followed: "${line}". Upload it too.`);
      else if (/^(-e|--editable)\b/.test(line)) warnings.push(`Editable/VCS requirement skipped: "${line}"`);
      continue;
    }
    if (/^\S+\s*@\s*\S+:\/\//.test(line) || /^(git\+|https?:\/\/|\.\/|\/)/.test(line)) {
      warnings.push(`URL/path requirement skipped: "${line}"`);
      continue;
    }
    const m = REQ_RE.exec(line);
    if (!m) {
      warnings.push(`Could not parse line: "${line}"`);
      continue;
    }
    const [, name, , op, ver] = m;
    const pinned = op === "==" || op === "===";
    if (pinned && ver?.includes("*")) {
      components.push(makeComponent("pypi", normalizePypiName(name), ver.replace(/\.\*$/, ""), { direct: true, unresolved: true, scope: "required" }));
      continue;
    }
    components.push(
      makeComponent("pypi", normalizePypiName(name), ver ?? "", {
        direct: true,
        scope: "required",
        unresolved: !pinned,
        hashes: hashes.length === 1 ? hashes : [],
      }),
    );
  }
  if (components.some((c) => c.unresolved)) {
    warnings.push("Some requirements are not pinned with ==. Pin versions (pip freeze / pip-compile) for an accurate SBOM.");
  }
  return { ecosystem: "pypi", file, components, direct: components.map((c) => c.purl), warnings };
}

// ------------------------------------------------------------------ poetry.lock
export function parsePoetryLock(file: string, content: string): ParseResult {
  let doc: Json;
  try {
    doc = parseToml(content) as Json;
  } catch (e) {
    throw new Error(`${file}: invalid TOML (${(e as Error).message})`);
  }
  const warnings: string[] = [];
  const legacyFiles = obj(obj(doc.metadata).files);
  const byName = new Map<string, Component>();
  const rawDeps = new Map<string, string[]>();
  for (const p of arr(doc.package).map(obj)) {
    const name = str(p.name);
    const version = str(p.version);
    if (!name || !version) continue;
    const norm = normalizePypiName(name);
    const files = arr(p.files).length ? arr(p.files) : arr(legacyFiles[name] ?? legacyFiles[norm]);
    const sdist = files.map(obj).find((f) => /\.(tar\.gz|zip)$/.test(str(f.file) ?? ""));
    const groups = arr(p.groups).map(String);
    const isDev = p.category === "dev" || (groups.length > 0 && !groups.includes("main"));
    byName.set(
      norm,
      makeComponent("pypi", norm, version, {
        hashes: sdist ? hexHash("SHA-256", str(sdist.hash)) : [],
        scope: isDev || p.optional === true ? "optional" : "required",
      }),
    );
    rawDeps.set(norm, Object.keys(obj(p.dependencies)).map(normalizePypiName));
  }
  for (const [n, deps] of rawDeps) {
    const c = byName.get(n)!;
    c.dependsOn = deps.map((d) => byName.get(d)?.purl).filter((x): x is string => Boolean(x));
  }
  return { ecosystem: "pypi", file, components: [...byName.values()], warnings };
}

// ------------------------------------------------------------------ Pipfile.lock
export function parsePipfileLock(file: string, content: string): ParseResult {
  const doc = obj(safeJson(file, content));
  const components: Component[] = [];
  for (const [section, scope] of [
    ["default", "required"],
    ["develop", "optional"],
  ] as const) {
    for (const [name, raw] of Object.entries(obj(doc[section]))) {
      const e = obj(raw);
      const v = str(e.version);
      if (!v) continue;
      const hashes = arr(e.hashes).map(String);
      components.push(
        makeComponent("pypi", normalizePypiName(name), v.replace(/^===?/, ""), {
          scope,
          // Pipfile.lock lists one hash per distribution file without file names;
          // a single hash is unambiguous, several are not.
          hashes: hashes.length === 1 ? hexHash("SHA-256", hashes[0]) : [],
          licenses: normalizeLicense(e.license),
        }),
      );
    }
  }
  return {
    ecosystem: "pypi",
    file,
    components,
    warnings: components.length ? [] : ["No packages found in Pipfile.lock."],
  };
}
