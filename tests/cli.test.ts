import { describe, expect, test } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { main, renderText, type CliIO } from "../src/cli";
import { runCheck } from "../src/check";

// Fixtures live in the monorepo root; point CRA_FIXTURES elsewhere if you run this standalone.
const fixtures = process.env.CRA_FIXTURES || path.join(__dirname, "../../../fixtures");
const hasFixtures = fs.existsSync(fixtures);

function io(cwd?: string, fetchImpl?: typeof fetch): CliIO & { outText: () => string; errText: () => string } {
  let out = "";
  let err = "";
  return {
    out: (s) => (out += s),
    err: (s) => (err += s),
    cwd,
    fetchImpl,
    color: false,
    outText: () => out,
    errText: () => err,
  };
}

const osvMock = () => {
  let firstName = "unknown";
  return (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/querybatch")) {
      const body = JSON.parse(String(init?.body)) as { queries: { package: { purl: string } }[] };
      const purl = body.queries[0].package.purl;
      firstName = purl.slice(purl.lastIndexOf("/") + 1).split("@")[0];
      return new Response(JSON.stringify({ results: body.queries.map((_, i) => (i === 0 ? { vulns: [{ id: "GHSA-test-1234" }] } : {})) }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        id: "GHSA-test-1234",
        summary: "Test vulnerability",
        database_specific: { severity: "HIGH" },
        affected: [{ package: { ecosystem: "npm", name: firstName }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] }],
      }),
      { status: 200 },
    );
  }) as unknown as typeof fetch;
};

describe("cra-check CLI", () => {
  test("--help and --version", async () => {
    const h = io();
    expect(await main(["--help"], h)).toBe(0);
    expect(h.outText()).toContain("Usage:");
    const v = io();
    expect(await main(["--version"], v)).toBe(0);
    expect(v.outText().trim()).toMatch(/^\d+\.\d+\.\d+$/);
  });

  test("errors: unknown flag, missing path, empty dir", async () => {
    expect(await main(["--nope"], io())).toBe(1);
    expect(await main(["does-not-exist"], io())).toBe(1);
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), "cra-check-empty-"));
    const o = io();
    expect(await main([empty], o)).toBe(1);
    expect(o.errText()).toContain("No supported dependency files");
    fs.rmSync(empty, { recursive: true, force: true });
  });
});

describe.skipIf(!hasFixtures)("cra-check CLI with fixtures", () => {
  test("scans a fixture offline and writes a CycloneDX SBOM", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cra-check-"));
    const o = io(dir);
    const code = await main([path.join(fixtures, "node-app"), "--offline"], o);
    expect(code).toBe(0);
    expect(o.outText()).toContain("Components");
    expect(o.outText()).toContain("CRA items this tool cannot check for you");
    expect(o.outText()).toContain("Not legal advice");
    const sbom = JSON.parse(fs.readFileSync(path.join(dir, "sbom.cdx.json"), "utf8"));
    expect(sbom.bomFormat).toBe("CycloneDX");
    expect(sbom.specVersion).toBe("1.5");
    expect(sbom.components.length).toBeGreaterThan(0);
    const refs = new Set(sbom.components.map((c: { "bom-ref": string }) => c["bom-ref"]));
    for (const d of sbom.dependencies) {
      expect(d.ref === "root-component" || refs.has(d.ref)).toBe(true);
      for (const dep of d.dependsOn) expect(refs.has(dep)).toBe(true);
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test("--no-sbom writes nothing; --json is machine readable", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cra-check-"));
    const o = io(dir);
    expect(await main([path.join(fixtures, "rust-app"), "--offline", "--no-sbom", "--json"], o)).toBe(0);
    expect(fs.readdirSync(dir)).toEqual([]);
    const data = JSON.parse(o.outText());
    expect(data.components).toBeGreaterThan(0);
    expect(data.vulnerabilities).toBeNull();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test("OSV findings render and --fail-on returns exit code 2", async () => {
    const ok = io(undefined, osvMock());
    expect(await main([path.join(fixtures, "node-app"), "--no-sbom"], ok)).toBe(0);
    expect(ok.outText()).toContain("GHSA-test-1234");
    expect(ok.outText()).toContain("fixed in 9.9.9");
    const failing = io(undefined, osvMock());
    expect(await main([path.join(fixtures, "node-app"), "--no-sbom", "--fail-on", "high"], failing)).toBe(2);
    expect(failing.errText()).toContain("findings at or above");
  });

  test("OSV failure is a warning, not a crash", async () => {
    const down = (async () => {
      throw new Error("network down");
    }) as unknown as typeof fetch;
    const o = io(undefined, down);
    expect(await main([path.join(fixtures, "go-app"), "--no-sbom"], o)).toBe(0);
    expect(o.outText()).toContain("Vulnerability lookup failed");
  });

  test("renderText shows ecosystems and checklist", async () => {
    const report = await runCheck({ target: path.join(fixtures, "python-app"), sbomPath: null, offline: true });
    const text = renderText(report, false);
    expect(text).toContain("pypi");
    expect(text).toContain("[ ] Cybersecurity risk assessment");
  });
});
