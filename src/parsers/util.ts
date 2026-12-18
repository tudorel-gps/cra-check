import type { Component, Ecosystem, Hash } from "./types";
import { makePurl } from "./purl";

/** Convert an SRI integrity string ("sha512-BASE64") to hashes. */
export function sriToHashes(integrity: string | undefined | null): Hash[] {
  if (!integrity) return [];
  const out: Hash[] = [];
  for (const part of integrity.trim().split(/\s+/)) {
    const m = /^(sha1|sha256|sha384|sha512)-(.+)$/.exec(part);
    if (!m) continue;
    const alg = ({ sha1: "SHA-1", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" } as const)[
      m[1] as "sha1" | "sha256" | "sha384" | "sha512"
    ];
    try {
      const hex = Buffer.from(m[2], "base64").toString("hex");
      const expected = { "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128 }[alg];
      if (hex.length === expected) out.push({ alg, content: hex });
    } catch {
      /* ignore malformed */
    }
  }
  return out;
}

export function hexHash(alg: Hash["alg"], value: string | undefined | null): Hash[] {
  if (!value) return [];
  const v = value.replace(/^(sha256|sha1|sha512|md5):/i, "").toLowerCase();
  const len: Record<Hash["alg"], number> = { "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128, MD5: 32 };
  return /^[0-9a-f]+$/.test(v) && v.length === len[alg] ? [{ alg, content: v }] : [];
}

export function dedupeHashes(hashes: Hash[]): Hash[] {
  const seen = new Set<string>();
  return hashes.filter((h) => {
    const k = `${h.alg}:${h.content}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export function makeComponent(
  ecosystem: Ecosystem,
  name: string,
  version: string,
  extra: Partial<Omit<Component, "name" | "version" | "ecosystem" | "purl">> = {},
): Component {
  return {
    name,
    version,
    ecosystem,
    purl: makePurl(ecosystem, name, version || undefined),
    licenses: extra.licenses ?? [],
    hashes: dedupeHashes(extra.hashes ?? []),
    dependsOn: extra.dependsOn ?? [],
    ...(extra.group ? { group: extra.group } : {}),
    ...(extra.supplier ? { supplier: extra.supplier } : {}),
    ...(extra.scope ? { scope: extra.scope } : {}),
    ...(extra.direct !== undefined ? { direct: extra.direct } : {}),
    ...(extra.unresolved ? { unresolved: true } : {}),
  };
}

export function normalizeLicense(lic: unknown): string[] {
  if (!lic) return [];
  if (typeof lic === "string") return lic.trim() ? [lic.trim()] : [];
  if (Array.isArray(lic)) return lic.flatMap(normalizeLicense);
  if (typeof lic === "object" && lic && "type" in lic) return normalizeLicense((lic as { type: unknown }).type);
  return [];
}

/** Strip a leading range operator to get a best-effort version from a semver range. */
export function cleanRange(range: string): { version: string; exact: boolean } {
  const r = range.trim();
  if (/^\d+\.\d+\.\d+([-+][\w.+-]*)?$/.test(r)) return { version: r, exact: true };
  const m = /(\d+(?:\.\d+){0,2}(?:[-+][\w.+-]*)?)/.exec(r);
  return { version: m ? m[1] : r, exact: false };
}

export function safeJson(file: string, content: string): unknown {
  try {
    return JSON.parse(content);
  } catch (e) {
    throw new Error(`${file}: invalid JSON (${(e as Error).message})`);
  }
}
