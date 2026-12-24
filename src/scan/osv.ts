import type { Component } from "../parsers/types";
import { OSV_ECOSYSTEM, normalizePypiName } from "../parsers/purl";
import { cvss3BaseScore, ratingForScore, SEVERITY_ORDER, type SeverityLevel } from "./cvss";

const OSV = "https://api.osv.dev/v1";
const MAX_DETAIL_FETCHES = 400;

export interface Finding {
  id: string;
  aliases: string[];
  summary: string;
  severity: SeverityLevel;
  score: number | null;
  fixedVersions: string[];
  url: string;
  component: { name: string; version: string; purl: string; direct?: boolean };
}

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  affected?: {
    package?: { name?: string; ecosystem?: string };
    severity?: { type: string; score: string }[];
    ranges?: { type: string; events: Record<string, string | undefined>[] }[];
    database_specific?: { severity?: string };
  }[];
}

export type FetchLike = typeof fetch;

const RETRY_DELAYS_MS = [300, 900];
const MAX_RESULT_PAGES = 10;

/** Fetch with two retries on network errors and temporary statuses. Timeouts are not retried: they already waited long enough. */
async function fetchWithRetry(fetchImpl: FetchLike, url: string, init: RequestInit, timeoutMs: number, retryUntil: number): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const last = () => attempt >= RETRY_DELAYS_MS.length || Date.now() >= retryUntil;
    try {
      const res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (last() || (res.status < 500 && res.status !== 429)) return res;
    } catch (e) {
      if (last() || (e as Error).name === "TimeoutError") throw e;
    }
    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAYS_MS[attempt]));
  }
}

function sameName(ecosystem: string, a?: string, b?: string) {
  if (!a || !b) return false;
  if (ecosystem === "pypi") return normalizePypiName(a) === normalizePypiName(b);
  if (ecosystem === "composer") return a.toLowerCase() === b.toLowerCase();
  return a === b;
}

const isMalware = (id: string) => id.startsWith("MAL-");
/** Malware has no score; list it before every scored finding. */
const sortScore = (f: Finding) => f.score ?? (isMalware(f.id) ? Infinity : 0);

export function summarizeVuln(v: OsvVuln, c: Component): Finding {
  const osvEco = OSV_ECOSYSTEM[c.ecosystem];
  const affected = (v.affected ?? []).filter((a) => a.package?.ecosystem?.split(":")[0] === osvEco && sameName(c.ecosystem, a.package?.name, c.name));
  const fixed = new Set<string>();
  for (const a of affected) for (const r of a.ranges ?? []) for (const e of r.events) if (e.fixed && r.type !== "GIT") fixed.add(e.fixed);
  const severities = [...(v.severity ?? []), ...affected.flatMap((a) => a.severity ?? [])];
  let score: number | null = null;
  const v3 = severities.find((s) => s.type === "CVSS_V3");
  if (v3) score = cvss3BaseScore(v3.score);
  let severity = ratingForScore(score);
  if (severity === "UNKNOWN") {
    const label = (v.database_specific?.severity ?? affected.find((a) => a.database_specific?.severity)?.database_specific?.severity ?? "").toUpperCase();
    const map: Record<string, SeverityLevel> = { CRITICAL: "CRITICAL", HIGH: "HIGH", MODERATE: "MEDIUM", MEDIUM: "MEDIUM", LOW: "LOW" };
    severity = map[label] ?? "UNKNOWN";
  }
  // Malicious-package advisories (MAL-...) carry no score, but nothing is worse than installing one.
  if (severity === "UNKNOWN" && isMalware(v.id)) severity = "CRITICAL";
  return {
    id: v.id,
    aliases: v.aliases ?? [],
    summary: (v.summary || v.details || "No summary provided.").split("\n")[0].slice(0, 300),
    severity,
    score,
    fixedVersions: [...fixed],
    url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
    component: { name: c.name, version: c.version, purl: c.purl, direct: c.direct },
  };
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (i < items.length) {
        const idx = i++;
        out[idx] = await fn(items[idx]);
      }
    }),
  );
  return out;
}

export interface OsvResult {
  findings: Finding[];
  scanned: number;
  skipped: number;
  warnings: string[];
  /** Set when some advisories were not read, so findings or severities may be missing. */
  incomplete?: string;
}

/** Query OSV.dev for known vulnerabilities. Only package names/versions are sent. */
export async function scanWithOsv(components: Component[], fetchImpl: FetchLike = fetch, timeoutMs = 30000, retryBudgetMs = 60000): Promise<OsvResult> {
  const warnings: string[] = [];
  const queryable = components.filter((c) => c.version && !c.unresolved);
  const skipped = components.length - queryable.length;
  if (skipped) warnings.push(`${skipped} component(s) without an exact version were not checked.`);

  const retryUntil = Date.now() + retryBudgetMs;
  const problems: string[] = [];
  const hits = new Map<string, Component[]>();
  for (let start = 0; start < queryable.length; start += 1000) {
    const chunk = queryable.slice(start, start + 1000);
    let pending: { c: Component; token?: string }[] = chunk.map((c) => ({ c }));
    for (let page = 0; page < MAX_RESULT_PAGES && pending.length; page++) {
      const body = JSON.stringify({ queries: pending.map(({ c, token }) => ({ package: { purl: c.purl }, ...(token ? { page_token: token } : {}) })) });
      const res = await fetchWithRetry(fetchImpl, `${OSV}/querybatch`, { method: "POST", headers: { "Content-Type": "application/json" }, body }, timeoutMs, retryUntil);
      if (!res.ok) throw new Error(`OSV error ${res.status}`);
      const data = (await res.json()) as { results?: { vulns?: { id: string }[]; next_page_token?: string }[] };
      const next: typeof pending = [];
      (data.results ?? []).forEach((r, idx) => {
        const { c } = pending[idx];
        for (const v of r.vulns ?? []) hits.set(v.id, [...(hits.get(v.id) ?? []), c]);
        if (r.next_page_token) next.push({ c, token: r.next_page_token });
      });
      pending = next;
    }
    if (pending.length) problems.push(`OSV.dev has more results for ${pending.length} component(s) than were read.`);
  }

  // Malware first, so the limit below never drops it.
  let ids = [...hits.keys()].sort((a, b) => Number(isMalware(b)) - Number(isMalware(a)));
  if (ids.length > MAX_DETAIL_FETCHES) {
    problems.push(`Showing details for the first ${MAX_DETAIL_FETCHES} of ${ids.length} advisories.`);
    ids = ids.slice(0, MAX_DETAIL_FETCHES);
  }
  const failed = new Set<string>();
  const details = await mapLimit(ids, 8, async (id) => {
    try {
      const res = await fetchWithRetry(fetchImpl, `${OSV}/vulns/${encodeURIComponent(id)}`, {}, timeoutMs, retryUntil);
      if (res.ok) return (await res.json()) as OsvVuln;
    } catch {
      // Counted below with the other failed ids.
    }
    failed.add(id);
    return { id } as OsvVuln;
  });
  if (failed.size) problems.push(`${failed.size} advisory record(s) could not be loaded from OSV.dev, so their severity is unknown.`);
  warnings.push(...problems);
  const findings: Finding[] = [];
  for (const v of details) for (const c of hits.get(v.id) ?? []) findings.push(summarizeVuln(v, c));
  findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || sortScore(b) - sortScore(a) || a.id.localeCompare(b.id));
  return { findings, scanned: queryable.length, skipped, warnings, incomplete: problems.join(" ") || undefined };
}

export function severityCounts(findings: Pick<Finding, "severity">[]): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, NONE: 0, UNKNOWN: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}
