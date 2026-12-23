import type { Component, Ecosystem, InputFile, ParseResult } from "./types";
import { directDepsFromPackageJson, parsePackageJson, parsePackageLock, parsePnpmLock, parseYarnLock } from "./npm";
import { parsePipfileLock, parsePoetryLock, parseRequirements } from "./python";
import { parseCargoLock, parseComposerLock, parseGemfileLock, parseGoMod, parseGoSum, parsePomXml } from "./others";
import { dedupeHashes } from "./util";

export * from "./types";

type Parser = (file: string, content: string) => ParseResult;

interface ParserDef {
  test: (base: string) => boolean;
  parse: Parser;
  kind: string;
  /** Lower = authoritative. Manifests without exact versions are only used if no lock exists. */
  manifestOnly?: boolean;
}

const PARSERS: ParserDef[] = [
  { kind: "package-lock.json", test: (b) => b === "package-lock.json" || b === "npm-shrinkwrap.json", parse: parsePackageLock },
  { kind: "yarn.lock", test: (b) => b === "yarn.lock", parse: parseYarnLock },
  { kind: "pnpm-lock.yaml", test: (b) => b === "pnpm-lock.yaml", parse: parsePnpmLock },
  { kind: "package.json", test: (b) => b === "package.json", parse: parsePackageJson, manifestOnly: true },
  { kind: "requirements.txt", test: (b) => /^requirements([-_.][\w.-]*)?\.txt$/.test(b) || b === "requirements.in", parse: parseRequirements },
  { kind: "poetry.lock", test: (b) => b === "poetry.lock", parse: parsePoetryLock },
  { kind: "Pipfile.lock", test: (b) => b === "Pipfile.lock", parse: parsePipfileLock },
  { kind: "go.mod", test: (b) => b === "go.mod", parse: parseGoMod },
  { kind: "go.sum", test: (b) => b === "go.sum", parse: parseGoSum, manifestOnly: true },
  { kind: "Cargo.lock", test: (b) => b === "Cargo.lock", parse: parseCargoLock },
  { kind: "composer.lock", test: (b) => b === "composer.lock", parse: parseComposerLock },
  { kind: "pom.xml", test: (b) => b === "pom.xml", parse: parsePomXml },
  { kind: "Gemfile.lock", test: (b) => b === "Gemfile.lock" || b === "gems.locked", parse: parseGemfileLock },
];

export const SUPPORTED_FILES = [
  "package.json",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "requirements.txt",
  "poetry.lock",
  "Pipfile.lock",
  "go.mod",
  "go.sum",
  "Cargo.lock",
  "composer.lock",
  "pom.xml",
  "Gemfile.lock",
];

export function basename(path: string): string {
  return path.split(/[\\/]/).pop() ?? path;
}

export function findParser(fileName: string): ParserDef | undefined {
  const b = basename(fileName);
  return PARSERS.find((p) => p.test(b));
}

export function isSupportedManifest(fileName: string): boolean {
  return Boolean(findParser(fileName));
}

export interface ParsedProject {
  components: Component[];
  direct: string[];
  root: { name?: string; version?: string; supplier?: string; licenses?: string[] };
  ecosystems: Ecosystem[];
  files: { name: string; kind: string; components: number }[];
  warnings: string[];
}

function dirOf(path: string) {
  const i = path.replace(/\\/g, "/").lastIndexOf("/");
  return i < 0 ? "" : path.slice(0, i);
}

/** Parse all files and merge them into one de-duplicated component list. */
export function parseProject(files: InputFile[]): ParsedProject {
  const warnings: string[] = [];
  const results: { def: ParserDef; res: ParseResult; file: InputFile }[] = [];
  for (const f of files) {
    const def = findParser(f.name);
    if (!def) {
      warnings.push(`${f.name}: unsupported file type, ignored.`);
      continue;
    }
    try {
      const res = def.parse(f.name, f.content);
      results.push({ def, res, file: f });
    } catch (e) {
      warnings.push((e as Error).message.startsWith(f.name) ? (e as Error).message : `${f.name}: ${(e as Error).message}`);
    }
  }

  // Lock files in the same directory make package.json / go.sum secondary.
  const npmLockDirs = new Set(
    results.filter((r) => r.res.ecosystem === "npm" && !r.def.manifestOnly).map((r) => dirOf(r.file.name)),
  );
  const goModDirs = new Set(results.filter((r) => r.def.kind === "go.mod").map((r) => dirOf(r.file.name)));

  const merged = new Map<string, Component>();
  const direct = new Set<string>();
  const root: ParsedProject["root"] = {};
  const fileSummaries: ParsedProject["files"] = [];

  for (const { def, res, file } of results) {
    const d = dirOf(file.name);
    let use = true;
    if (def.kind === "package.json" && npmLockDirs.has(d)) use = false;
    if (def.kind === "go.sum" && goModDirs.has(d)) use = false;
    if (res.root) {
      root.name ??= res.root.name;
      root.version ??= res.root.version;
      root.supplier ??= res.root.supplier;
      if (!root.licenses?.length && res.root.licenses?.length) root.licenses = res.root.licenses;
    }
    fileSummaries.push({ name: file.name, kind: def.kind, components: use ? res.components.length : 0 });
    // Warnings of a manifest superseded by a lock file are not relevant.
    if (use) warnings.push(...res.warnings.map((w) => (w.startsWith(file.name) ? w : `${file.name}: ${w}`)));
    if (!use) {
      // Use package.json only to mark direct deps in the lock file.
      if (def.kind === "package.json") {
        const deps = directDepsFromPackageJson(file.content);
        for (const r of results) {
          if (r.res.ecosystem !== "npm" || r.def.manifestOnly || dirOf(r.file.name) !== d) continue;
          // Exact entries first, so that two versions of one package are both found.
          const names = new Set<string>();
          for (const dep of deps) {
            const purl = r.res.findDirect?.(dep.alias, dep.range);
            const c = purl ? r.res.components.find((o) => o.purl === purl) : undefined;
            if (!c) {
              names.add(dep.name);
              continue;
            }
            c.direct = true;
            direct.add(c.purl);
          }
          for (const c of r.res.components) if (names.has(c.name) && !c.direct) {
            // the top-level (hoisted) copy is the direct one; prefer first match
            if (!r.res.components.some((o) => o.name === c.name && o.direct)) {
              c.direct = true;
              direct.add(c.purl);
            }
          }
        }
      }
      continue;
    }
    for (const c of res.components) {
      const existing = merged.get(c.purl);
      if (!existing) {
        merged.set(c.purl, { ...c, dependsOn: [...c.dependsOn], hashes: [...c.hashes], licenses: [...c.licenses] });
      } else {
        existing.hashes = dedupeHashes([...existing.hashes, ...c.hashes]);
        existing.licenses = [...new Set([...existing.licenses, ...c.licenses])];
        existing.dependsOn = [...new Set([...existing.dependsOn, ...c.dependsOn])];
        existing.direct = existing.direct || c.direct;
        if (existing.scope === "optional" && c.scope === "required") existing.scope = "required";
        existing.supplier ??= c.supplier;
        existing.unresolved = existing.unresolved && c.unresolved ? true : undefined;
        if (!existing.unresolved) delete existing.unresolved;
      }
    }
    for (const p of res.direct ?? []) direct.add(p);
  }
  for (const c of merged.values()) if (c.direct) direct.add(c.purl);
  for (const p of direct) {
    const c = merged.get(p);
    if (c) c.direct = true;
  }
  // Drop edges that point outside the component set.
  for (const c of merged.values()) c.dependsOn = c.dependsOn.filter((p) => merged.has(p) && p !== c.purl);

  const components = [...merged.values()].sort((a, b) => a.purl.localeCompare(b.purl));
  return {
    components,
    direct: [...direct].filter((p) => merged.has(p)),
    root,
    ecosystems: [...new Set(components.map((c) => c.ecosystem))],
    files: fileSummaries,
    warnings,
  };
}
