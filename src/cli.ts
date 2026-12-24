import { CHECKLIST, SITE_URL } from "./config";
import { runCheck, type CheckReport } from "./check";
import { TOOL_NAME, TOOL_VERSION } from "./sbom";
import type { FetchLike } from "./scan/osv";
import type { SeverityLevel } from "./scan/cvss";

const USAGE = `cra-check ${TOOL_VERSION} - check dependencies for CRA readiness

Usage:
  npx @tefitzco/cra-check [path] [options]
  cra-check [path] [options]   (when installed globally)

  path                 Directory or dependency file to scan (default: .)

Options:
  --sbom <file>        Write the CycloneDX 1.5 SBOM to <file> (default: sbom.cdx.json)
  --no-sbom            Do not write an SBOM file
  --offline            Skip the OSV.dev vulnerability lookup
  --fail-on <sev>      Exit with code 2 if a finding has this severity or worse
                       (critical | high | medium | low | none). Default: never fail
  --json               Print a machine-readable report instead of text
  --exclude <dir>      Skip an additional directory (repeatable)
  --no-color           Disable colors
  -h, --help           Show this help
  -v, --version        Show the version

Reads manifests locally. Only package names and versions are sent to OSV.dev.
No source code and no SBOM is ever uploaded.

Not legal advice. Need the CRA documents? ${SITE_URL}
`;

const SEV_ORDER: SeverityLevel[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE"];
const FAIL_ON: Record<string, SeverityLevel> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW" };

export interface CliIO {
  out: (s: string) => void;
  err: (s: string) => void;
  cwd?: string;
  fetchImpl?: FetchLike;
  color?: boolean;
}

interface Args {
  target: string;
  sbomPath?: string | null;
  offline: boolean;
  json: boolean;
  failOn?: SeverityLevel;
  exclude: string[];
  help: boolean;
  version: boolean;
}

export function parseArgs(argv: string[]): Args {
  const a: Args = { target: ".", offline: false, json: false, exclude: [], help: false, version: false };
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "-h":
      case "--help":
        a.help = true;
        break;
      case "-v":
      case "--version":
        a.version = true;
        break;
      case "--offline":
        a.offline = true;
        break;
      case "--json":
        a.json = true;
        break;
      case "--no-sbom":
        a.sbomPath = null;
        break;
      case "--sbom": {
        const v = argv[++i];
        if (!v) throw new Error("--sbom needs a file name.");
        a.sbomPath = v;
        break;
      }
      case "--fail-on": {
        const v = argv[++i];
        if (!v || (v !== "none" && !(v in FAIL_ON))) throw new Error("--fail-on needs one of: critical, high, medium, low, none.");
        a.failOn = FAIL_ON[v]; // undefined for "none": never fail
        break;
      }
      case "--exclude": {
        const v = argv[++i];
        if (!v) throw new Error("--exclude needs a directory name.");
        a.exclude.push(v);
        break;
      }
      default:
        if (arg.startsWith("-")) throw new Error(`Unknown option: ${arg}`);
        rest.push(arg);
    }
  }
  if (rest.length > 1) throw new Error("Only one path can be scanned at a time.");
  if (rest[0]) a.target = rest[0];
  return a;
}

function colorize(enabled: boolean) {
  const wrap = (code: number) => (s: string) => (enabled ? `\u001b[${code}m${s}\u001b[0m` : s);
  return { bold: wrap(1), dim: wrap(2), red: wrap(31), green: wrap(32), yellow: wrap(33), blue: wrap(36), magenta: wrap(35) };
}

const SEV_COLOR: Record<SeverityLevel, keyof ReturnType<typeof colorize>> = {
  CRITICAL: "magenta",
  HIGH: "red",
  MEDIUM: "yellow",
  LOW: "blue",
  UNKNOWN: "dim",
  NONE: "dim",
};

export function renderText(r: CheckReport, color = false, version = TOOL_VERSION): string {
  const c = colorize(color);
  const lines: string[] = [];
  lines.push(c.bold(`${TOOL_NAME} ${version}`) + c.dim(" - CRA dependency check"));
  lines.push("");
  lines.push(`${c.bold("Scanned")} ${r.files.length} file(s) in ${r.root}${r.ecosystems.length ? ` (${r.ecosystems.join(", ")})` : ""}`);
  for (const f of r.files) lines.push(c.dim(`  ${f.name}  ${f.components ? `${f.components} component(s)` : "no components (superseded or empty)"}`));
  lines.push("");
  lines.push(`${c.bold("Components")} ${r.components} (${r.direct} direct)`);
  if (r.licenses.length) {
    lines.push(`${c.bold("Licenses")}   ${r.licenses.map((l) => `${l.license} ${l.count}`).join(", ")}`);
    const flagged = r.licenses.filter((l) => l.risk !== "permissive");
    if (flagged.length) lines.push(c.yellow(`           review: ${flagged.map((l) => `${l.license} (${l.riskLabel})`).join(", ")}`));
  }
  if (!r.vulnerabilities) {
    lines.push(`${c.bold("Vulnerabilities")} not checked (offline or OSV.dev unreachable)`);
  } else {
    const s = r.severity;
    const counts = SEV_ORDER.filter((k) => s[k] > 0).map((k) => `${k} ${s[k]}`).join(", ");
    lines.push(`${c.bold("Vulnerabilities")} ${r.vulnerabilities.findings.length} finding(s)${counts ? `: ${counts}` : ""} ${c.dim("(OSV.dev)")}`);
    for (const f of r.vulnerabilities.findings.slice(0, 10)) {
      const sev = c[SEV_COLOR[f.severity]](f.severity.padEnd(8));
      const score = f.score !== null ? String(f.score).padStart(4) : "   -";
      lines.push(`  ${sev} ${score}  ${f.id}  ${f.component.name}@${f.component.version}${f.fixedVersions.length ? c.green(`  -> fixed in ${f.fixedVersions.join(", ")}`) : ""}`);
    }
    if (r.vulnerabilities.findings.length > 10) lines.push(c.dim(`  ... ${r.vulnerabilities.findings.length - 10} more`));
  }
  if (r.sbomPath) lines.push("", `${c.bold("SBOM")} ${r.sbomPath} ${c.dim(`(CycloneDX ${r.sbom.specVersion}, ${r.sbom.components.length} components)`)}`);
  if (r.warnings.length) {
    lines.push("");
    for (const w of r.warnings) lines.push(c.yellow(`note: ${w}`));
  }
  lines.push("", c.bold("CRA items this tool cannot check for you:"));
  for (const item of CHECKLIST) lines.push(`  [ ] ${item.title} ${c.dim(`(${item.article})`)}`);
  lines.push("", `Templates for these documents and a guided checklist: ${SITE_URL}`);
  lines.push(c.dim("Not legal advice. Verify against Regulation (EU) 2024/2847."));
  return lines.join("\n") + "\n";
}

export function renderJson(r: CheckReport): string {
  return JSON.stringify(
    {
      root: r.root,
      files: r.files,
      ecosystems: r.ecosystems,
      components: r.components,
      direct: r.direct,
      product: r.product,
      licenses: r.licenses,
      vulnerabilities: r.vulnerabilities
        ? { scanned: r.vulnerabilities.scanned, skipped: r.vulnerabilities.skipped, severity: r.severity, findings: r.vulnerabilities.findings }
        : null,
      sbomPath: r.sbomPath,
      warnings: r.warnings,
    },
    null,
    2,
  );
}

/** CLI entry point. Returns the exit code (0 ok, 1 error, 2 findings at/above --fail-on). */
export async function main(argv: string[], io: CliIO): Promise<number> {
  let args: Args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    io.err(`cra-check: ${(e as Error).message}\n`);
    io.err("Run with --help for usage.\n");
    return 1;
  }
  if (args.help) {
    io.out(USAGE);
    return 0;
  }
  if (args.version) {
    io.out(`${TOOL_VERSION}\n`);
    return 0;
  }
  const color = io.color ?? Boolean(process.stdout.isTTY && !process.env.NO_COLOR);
  try {
    const report = await runCheck({
      target: args.target,
      cwd: io.cwd,
      sbomPath: args.sbomPath,
      offline: args.offline,
      fetchImpl: io.fetchImpl,
      exclude: args.exclude,
    });
    io.out(args.json ? renderJson(report) : renderText(report, color));
    if (args.failOn) {
      if (report.incomplete) io.err(`cra-check: warning: --fail-on was not fully checked. ${report.incomplete}\n`);
      const worst = report.severity;
      const threshold = SEV_ORDER.indexOf(args.failOn);
      const hit = SEV_ORDER.some((sev, idx) => idx <= threshold && worst[sev] > 0);
      if (hit) {
        io.err(`cra-check: findings at or above "${args.failOn}" severity.\n`);
        return 2;
      }
    }
    return 0;
  } catch (e) {
    io.err(`cra-check: ${(e as Error).message}\n`);
    return 1;
  }
}
