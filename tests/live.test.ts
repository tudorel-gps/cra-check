import { describe, expect, test } from "vitest";
import { parseProject } from "../src/parsers";
import { scanWithOsv } from "../src/scan/osv";

// Real lock files (pinned commits) against the real OSV.dev. Needs the network, so it is opt-in:
//   CRA_LIVE=1 npm test
// Package counts were worked out with a separate script, not with this tool.
const PROJECTS = [
  { file: "package-lock.json", url: "npm/cli/7acc37758c66bd6c7fb04d80e21b61c2e886a71a/package-lock.json", components: 979 },
  { file: "yarn.lock", url: "facebook/react/ec57b8ff4b6e9ae7f2de1f71968648c99b252130/yarn.lock", components: 2042 },
  { file: "pnpm-lock.yaml", url: "vuejs/core/132459294e814399d3e9e9f8f0fb8cc5bd30a4e2/pnpm-lock.yaml", components: 608 },
  { file: "Cargo.lock", url: "BurntSushi/ripgrep/669cb4c755db20b26c3af3d923c042ae224c7496/Cargo.lock", components: 54 },
];

describe.skipIf(!process.env.CRA_LIVE)("real projects and the real OSV.dev", () => {
  test.each(PROJECTS)("$url", { timeout: 60_000 }, async ({ file, url, components }) => {
    const res = await fetch(`https://raw.githubusercontent.com/${url}`);
    expect(res.status).toBe(200);
    const project = parseProject([{ name: file, content: await res.text() }]);
    expect(project.components).toHaveLength(components);
    const osv = await scanWithOsv(project.components);
    expect(osv.scanned).toBe(components);
    // A MAL- advisory here would mean a package was looked up under the wrong name.
    expect(osv.findings.filter((f) => f.id.startsWith("MAL-"))).toEqual([]);
  });

  test("finds a known vulnerability in lodash 4.17.20", { timeout: 60_000 }, async () => {
    const project = parseProject([{ name: "package.json", content: JSON.stringify({ dependencies: { lodash: "4.17.20" } }) }]);
    const { findings } = await scanWithOsv(project.components);
    expect(findings.find((f) => f.id === "GHSA-35jh-r3h4-6jhm")).toMatchObject({ severity: "HIGH", fixedVersions: expect.arrayContaining(["4.17.21"]) });
  });
});
