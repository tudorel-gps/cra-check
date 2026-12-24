import fs from "node:fs";
import path from "node:path";
import { isSupportedManifest, parseProject, type ParsedProject } from "./parsers";
import { toCycloneDx, type CycloneDxDocument } from "./sbom";
import { scanWithOsv, severityCounts, type FetchLike, type Finding, type OsvResult } from "./scan/osv";
import { classifyLicense, licenseString, LICENSE_RISK_LABEL, type LicenseRisk } from "./licenses";

export const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  "vendor",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".cache",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  ".gradle",
  ".mvn",
  "Pods",
  ".terraform",
  "coverage",
]);

export const MAX_FILES = 5000;

export interface DiscoveredFile {
  /** Relative path with forward slashes. */
  name: string;
  /** Absolute path. */
  abs: string;
}

/** Find supported dependency files below `root`, skipping vendored/build directories. */
export function discoverManifests(root: string, extraExclude: string[] = [], maxFiles = MAX_FILES): DiscoveredFile[] {
  const exclude = new Set([...IGNORED_DIRS, ...extraExclude]);
  const out: DiscoveredFile[] = [];
  const walk = (dir: string) => {
    if (out.length >= maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (out.length >= maxFiles) return;
      const abs = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!exclude.has(e.name)) walk(abs);
      } else if (e.isFile() && isSupportedManifest(e.name)) {
        out.push({ name: path.relative(root, abs).split(path.sep).join("/"), abs });
      }
    }
  };
  walk(root);
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

export interface LicenseRow {
  license: string;
  risk: LicenseRisk;
  riskLabel: string;
  count: number;
}

export function summarizeLicenses(components: ParsedProject["components"]): LicenseRow[] {
  const rows = new Map<string, LicenseRow>();
  for (const c of components) {
    const lic = licenseString(c.licenses) || "Unknown";
    const risk = lic === "Unknown" ? "unknown" : classifyLicense(lic);
    const row = rows.get(lic) ?? { license: lic, risk, riskLabel: LICENSE_RISK_LABEL[risk], count: 0 };
    row.count++;
    rows.set(lic, row);
  }
  const order: LicenseRisk[] = ["network-copyleft", "strong-copyleft", "unknown", "other", "weak-copyleft", "permissive"];
  return [...rows.values()].sort((a, b) => order.indexOf(a.risk) - order.indexOf(b.risk) || b.count - a.count);
}

export interface CheckOptions {
  /** Directory or file to scan. */
  target: string;
  /** Base directory for relative paths (defaults to process.cwd()). */
  cwd?: string;
  /** Where to write the SBOM; null disables writing. Defaults to sbom.cdx.json in cwd. */
  sbomPath?: string | null;
  offline?: boolean;
  fetchImpl?: FetchLike;
  exclude?: string[];
}

export interface CheckReport {
  root: string;
  files: { name: string; kind: string; components: number }[];
  ecosystems: string[];
  components: number;
  direct: number;
  product: { name: string; version?: string };
  licenses: LicenseRow[];
  vulnerabilities: OsvResult | null;
  severity: ReturnType<typeof severityCounts>;
  sbom: CycloneDxDocument;
  sbomPath: string | null;
  warnings: string[];
  /** Set when the vulnerability lookup failed or missed advisories (not when it was skipped with offline). */
  incomplete?: string;
}

export async function runCheck(opts: CheckOptions): Promise<CheckReport> {
  const cwd = opts.cwd ?? process.cwd();
  const abs = path.resolve(cwd, opts.target);
  const root = fs.existsSync(abs) && fs.statSync(abs).isDirectory() ? abs : fs.existsSync(abs) ? path.dirname(abs) : null;
  if (!root) throw new Error(`Path not found: ${opts.target}`);

  let discovered = discoverManifests(root, opts.exclude ?? []);
  const single = path.resolve(cwd, opts.target);
  if (fs.existsSync(single) && fs.statSync(single).isFile()) discovered = [{ name: path.basename(single), abs: single }];
  if (discovered.length === 0) throw new Error(`No supported dependency files found in ${root}. Supported: package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, poetry.lock, Pipfile.lock, go.mod, go.sum, Cargo.lock, composer.lock, pom.xml, Gemfile.lock`);

  const files = discovered.map((f) => ({ name: f.name, content: fs.readFileSync(f.abs, "utf8") }));
  const parsed = parseProject(files);
  if (parsed.components.length === 0) throw new Error(parsed.warnings[0] ?? "No dependencies found in the scanned files.");

  const product = {
    name: parsed.root.name || path.basename(root),
    version: parsed.root.version,
    supplier: parsed.root.supplier,
    licenses: parsed.root.licenses,
  };
  const sbom = toCycloneDx({ product, components: parsed.components, direct: parsed.direct });

  let sbomPath: string | null = null;
  if (opts.sbomPath !== null) {
    sbomPath = path.resolve(cwd, opts.sbomPath ?? "sbom.cdx.json");
    fs.writeFileSync(sbomPath, JSON.stringify(sbom, null, 2) + "\n", "utf8");
  }

  let vulnerabilities: OsvResult | null = null;
  let incomplete: string | undefined;
  const warnings = [...parsed.warnings];
  if (!opts.offline) {
    try {
      vulnerabilities = await scanWithOsv(parsed.components, opts.fetchImpl ?? fetch);
      warnings.push(...vulnerabilities.warnings);
      incomplete = vulnerabilities.incomplete;
    } catch (e) {
      incomplete = `Vulnerability lookup failed (${(e as Error).message}). Re-run when OSV.dev is reachable.`;
      warnings.push(incomplete);
    }
  }

  return {
    root,
    files: parsed.files,
    ecosystems: parsed.ecosystems,
    components: parsed.components.length,
    direct: parsed.direct.length,
    product: { name: product.name, version: product.version },
    licenses: summarizeLicenses(parsed.components),
    vulnerabilities,
    severity: severityCounts(vulnerabilities?.findings ?? []),
    sbom,
    sbomPath,
    warnings,
    incomplete,
  };
}

export type { Finding };
