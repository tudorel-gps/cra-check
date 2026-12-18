/**
 * CVSS v3.0 / v3.1 base score calculator (FIRST specification, section 7).
 * Used to turn OSV severity vectors into a numeric score and rating.
 */
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function cvss3BaseScore(vector: string): number | null {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(vector.trim());
  if (!m) return null;
  const parts = Object.fromEntries(m[1].split("/").map((p) => p.split(":") as [string, string]));
  const { AV, AC, PR, UI, S, C, I, A } = parts as Record<string, string>;
  if (!AV || !AC || !PR || !UI || !S || !C || !I || !A) return null;
  const scope = S === "C" ? "C" : "U";
  const av = W.AV[AV as keyof typeof W.AV];
  const ac = W.AC[AC as keyof typeof W.AC];
  const pr = W.PR[scope][PR as keyof (typeof W.PR)["U"]];
  const ui = W.UI[UI as keyof typeof W.UI];
  const c = W.CIA[C as keyof typeof W.CIA];
  const i = W.CIA[I as keyof typeof W.CIA];
  const a = W.CIA[A as keyof typeof W.CIA];
  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return scope === "U"
    ? roundUp(Math.min(impact + exploitability, 10))
    : roundUp(Math.min(1.08 * (impact + exploitability), 10));
}

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE" | "UNKNOWN";

export function ratingForScore(score: number | null | undefined): SeverityLevel {
  if (score === null || score === undefined) return "UNKNOWN";
  if (score === 0) return "NONE";
  if (score < 4) return "LOW";
  if (score < 7) return "MEDIUM";
  if (score < 9) return "HIGH";
  return "CRITICAL";
}

export const SEVERITY_ORDER: SeverityLevel[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"];
