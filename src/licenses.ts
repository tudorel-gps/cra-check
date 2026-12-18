import { SPDX_IDS as spdxIds } from "./spdx-ids";

const SPDX_IDS: string[] = spdxIds;
const SPDX_LOWER = new Map(SPDX_IDS.map((id) => [id.toLowerCase(), id]));

/** Common non-SPDX spellings found in manifests. */
const ALIASES: Record<string, string> = {
  "apache 2.0": "Apache-2.0",
  "apache-2": "Apache-2.0",
  "apache 2": "Apache-2.0",
  "apache license 2.0": "Apache-2.0",
  "apache license, version 2.0": "Apache-2.0",
  "apache software license": "Apache-2.0",
  "the apache software license, version 2.0": "Apache-2.0",
  "mit license": "MIT",
  "bsd": "BSD-3-Clause",
  "new bsd license": "BSD-3-Clause",
  "bsd license": "BSD-3-Clause",
  "simplified bsd": "BSD-2-Clause",
  "isc license": "ISC",
  "gplv2": "GPL-2.0-only",
  "gplv3": "GPL-3.0-only",
  "gpl-2.0": "GPL-2.0-only",
  "gpl-3.0": "GPL-3.0-only",
  "lgpl-2.1": "LGPL-2.1-only",
  "lgpl-3.0": "LGPL-3.0-only",
  "agpl-3.0": "AGPL-3.0-only",
  "mpl 2.0": "MPL-2.0",
  "mozilla public license 2.0": "MPL-2.0",
  "public domain": "Unlicense",
  "python software foundation license": "PSF-2.0",
  "psf": "PSF-2.0",
};

export function toSpdxId(name: string): string | null {
  const n = name.trim().replace(/^\(|\)$/g, "");
  return SPDX_LOWER.get(n.toLowerCase()) ?? ALIASES[n.toLowerCase()] ?? null;
}

export function isSpdxExpression(s: string): boolean {
  if (!/\s(AND|OR|WITH)\s/.test(s)) return false;
  const tokens = s.replace(/[()]/g, " ").split(/\s+/).filter(Boolean);
  return tokens.every((t) => ["AND", "OR", "WITH"].includes(t) || SPDX_LOWER.has(t.toLowerCase()) || /^LicenseRef-[\w.-]+$/.test(t) || /-exception$/i.test(t) || /exception/i.test(t));
}

export type LicenseRisk = "permissive" | "weak-copyleft" | "strong-copyleft" | "network-copyleft" | "unknown" | "other";

const STRONG = /^(GPL-|AGPL-|SSPL|EUPL-|OSL-|CC-BY-SA|CC-BY-NC|RPL-|Sleepycat)/i;
const NETWORK = /^(AGPL-|SSPL|RPL-|OSL-)/i;
const WEAK = /^(LGPL-|MPL-|EPL-|CDDL-|CPL-|MS-RL|APSL-|LGPLLR|CECILL-C)/i;
const PERMISSIVE =
  /^(MIT|ISC|BSD-|Apache-|0BSD|Unlicense|CC0-|Zlib|PSF-|Python-|BSL-1\.0|Artistic-2\.0|X11|Unicode-|BlueOak-|WTFPL|MIT-0|PostgreSQL|NCSA|CC-BY-[34]\.0$|OpenSSL|curl|HPND)/i;

/** Classify a single SPDX id or expression. For "A OR B" the most permissive option wins. */
export function classifyLicense(lic: string | undefined | null): LicenseRisk {
  if (!lic || /^(NOASSERTION|NONE|UNKNOWN|SEE LICENSE)/i.test(lic.trim())) return "unknown";
  const expr = lic.trim();
  if (/\sOR\s/.test(expr)) {
    const parts = expr.replace(/[()]/g, "").split(/\s+OR\s+/).map(classifyLicense);
    const order: LicenseRisk[] = ["permissive", "weak-copyleft", "other", "strong-copyleft", "network-copyleft", "unknown"];
    return parts.sort((a, b) => order.indexOf(a) - order.indexOf(b))[0];
  }
  if (/\sAND\s/.test(expr)) {
    const parts = expr.replace(/[()]/g, "").split(/\s+AND\s+/).map(classifyLicense);
    const order: LicenseRisk[] = ["unknown", "network-copyleft", "strong-copyleft", "weak-copyleft", "other", "permissive"];
    return parts.sort((a, b) => order.indexOf(a) - order.indexOf(b))[0];
  }
  const id = toSpdxId(expr.split(/\s+WITH\s+/)[0]) ?? expr;
  if (NETWORK.test(id)) return "network-copyleft";
  if (STRONG.test(id)) return "strong-copyleft";
  if (WEAK.test(id)) return "weak-copyleft";
  if (PERMISSIVE.test(id)) return "permissive";
  return toSpdxId(id) ? "other" : "unknown";
}

export const LICENSE_RISK_LABEL: Record<LicenseRisk, string> = {
  permissive: "Permissive",
  "weak-copyleft": "Weak copyleft",
  "strong-copyleft": "Strong copyleft",
  "network-copyleft": "Network copyleft",
  other: "Other (review)",
  unknown: "Unknown",
};

export function isFlagged(risk: LicenseRisk) {
  return risk !== "permissive";
}

/** Single display string for a component's licenses. */
export function licenseString(licenses: string[]): string {
  if (licenses.length === 0) return "";
  if (licenses.length === 1) return licenses[0];
  return licenses.map((l) => (/\s/.test(l) ? `(${l})` : l)).join(" OR ");
}
