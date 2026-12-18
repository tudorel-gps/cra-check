import { describe, expect, test } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { parseProject } from "../src/parsers";
import { discoverManifests } from "../src/check";

// Fixtures live in the monorepo root; point CRA_FIXTURES elsewhere if you run this standalone.
const root = process.env.CRA_FIXTURES || path.join(__dirname, "../../../fixtures");
const hasFixtures = fs.existsSync(root);
const fx = (dir: string) =>
  fs.readdirSync(path.join(root, dir)).map((f) => ({ name: f, content: fs.readFileSync(path.join(root, dir, f), "utf8") }));

describe.skipIf(!hasFixtures)("fixtures parse", () => {
  test.each(fs.readdirSync(root))("%s", (dir) => {
    const p = parseProject(fx(dir));
    expect(p.components.length).toBeGreaterThan(0);
    for (const c of p.components) expect(c.purl).toMatch(/^pkg:/);
  });

  test("node-app lock file wins over package.json", () => {
    const p = parseProject(fx("node-app"));
    expect(p.components).toHaveLength(6);
    expect(p.components.every((c) => !c.unresolved)).toBe(true);
    expect(p.direct).toContain("pkg:npm/express@4.17.1");
  });

  test("go-app merges go.mod and go.sum", () => {
    const p = parseProject(fx("go-app"));
    expect(p.components).toHaveLength(3);
    expect(p.ecosystems).toEqual(["golang"]);
  });

  test("pom.xml resolves properties", () => {
    const p = parseProject(fx("java-app"));
    expect(p.components.find((c) => c.name === "org.apache.logging.log4j:log4j-core")?.version).toBe("2.14.1");
  });

  test("discovers manifests recursively and skips vendored dirs", () => {
    const found = discoverManifests(root);
    const names = found.map((f) => f.name);
    expect(names).toEqual(expect.arrayContaining(["node-app/package-lock.json", "go-app/go.mod", "rust-app/Cargo.lock", "java-app/pom.xml"]));
    expect(names.some((n) => n.includes("node_modules"))).toBe(false);
  });
});
