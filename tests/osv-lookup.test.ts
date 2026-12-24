import path from "node:path";
import { describe, expect, test } from "vitest";
import { main, type CliIO } from "../src/cli";
import { parseProject } from "../src/parsers";
import { scanWithOsv } from "../src/scan/osv";

const fixture = path.join(__dirname, "fixtures/node-app");
const { components } = parseProject([{ name: "package-lock.json", content: JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" } } }) }]);
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

/** OSV double: `ids` are the advisories of the first component, `detail` answers the advisory requests. */
function osv(ids: string[], detail: (id: string, attempt: number) => Response) {
  const attempts = new Map<string, number>();
  return (async (url: string | URL | Request) => {
    if (String(url).endsWith("/querybatch")) return json({ results: [{ vulns: ids.map((id) => ({ id })) }] });
    const id = String(url).split("/").pop()!;
    attempts.set(id, (attempts.get(id) ?? 0) + 1);
    return detail(id, attempts.get(id)!);
  }) as unknown as typeof fetch;
}

async function run(args: string[], fetchImpl: typeof fetch) {
  let err = "";
  let out = "";
  const io: CliIO = { out: (s) => (out += s), err: (s) => (err += s), fetchImpl, color: false };
  return { code: await main([fixture, "--no-sbom", ...args], io), err, out };
}

describe("OSV lookup", () => {
  test("a temporary error on an advisory is retried", async () => {
    const r = await scanWithOsv(components, osv(["GHSA-x"], (id, n) => (n === 1 ? json({}, 503) : json({ id, database_specific: { severity: "CRITICAL" } }))));
    expect(r.findings[0].severity).toBe("CRITICAL");
    expect(r.incomplete).toBeUndefined();
  });

  test("an advisory that cannot be loaded is reported, not silently unknown", async () => {
    const r = await scanWithOsv(components, osv(["GHSA-x"], () => json({}, 503)));
    expect(r.findings[0].severity).toBe("UNKNOWN");
    expect(r.incomplete).toContain("1 advisory record");
    expect(r.warnings).toContain(r.incomplete);
  });

  test("all result pages are read", async () => {
    const paged = (async (url: string | URL | Request, init?: RequestInit) => {
      if (!String(url).endsWith("/querybatch")) return json({ id: String(url).split("/").pop() });
      const token = JSON.parse(String(init?.body)).queries[0].page_token;
      return json({ results: [token ? { vulns: [{ id: "GHSA-2" }] } : { vulns: [{ id: "GHSA-1" }], next_page_token: "p2" }] });
    }) as unknown as typeof fetch;
    expect((await scanWithOsv(components, paged)).findings.map((f) => f.id)).toEqual(["GHSA-1", "GHSA-2"]);
  });

  test("a result list that never ends is reported as incomplete", async () => {
    const endless = (async (url: string | URL | Request) =>
      json(String(url).endsWith("/querybatch") ? { results: [{ vulns: [{ id: "GHSA-1" }], next_page_token: "more" }] } : { id: "GHSA-1" })) as unknown as typeof fetch;
    expect((await scanWithOsv(components, endless)).incomplete).toContain("more results");
  });

  test("retries stop when their time budget is used up", async () => {
    let calls = 0;
    const r = await scanWithOsv(components, osv(["GHSA-x"], () => (calls++, json({}, 503))), 30000, 0);
    expect(calls).toBe(1);
    expect(r.incomplete).toContain("1 advisory record");
  });

  test("malware is listed first and survives the limit on advisories", async () => {
    const ids = [...Array.from({ length: 450 }, (_, i) => `GHSA-${i}`), "MAL-2025-1"];
    const r = await scanWithOsv(components, osv(ids, (id) => json(id.startsWith("MAL-") ? { id } : { id, severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] })));
    expect(r.findings[0].id).toBe("MAL-2025-1");
  });
});

describe("--fail-on", () => {
  test("none never fails", async () => {
    expect((await run(["--fail-on", "none"], osv(["MAL-2025-1"], (id) => json({ id })))).code).toBe(0);
  });

  test("says so when OSV.dev could not be reached", async () => {
    const down = (async () => { throw new Error("network down"); }) as unknown as typeof fetch;
    const r = await run(["--fail-on", "critical"], down);
    expect(r.code).toBe(0);
    expect(r.err).toContain("--fail-on was not fully checked");
  });
});
