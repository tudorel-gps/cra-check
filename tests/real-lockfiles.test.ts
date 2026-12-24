import { describe, expect, test } from "vitest";
import { parseProject } from "../src/parsers";

// Excerpts copied from the lock files of public projects (both MIT licensed).

/** vuejs/core pnpm-lock.yaml: pnpm writes its own download as a first YAML document. */
const VUE_PNPM_LOCK = `---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.29.0
        version: 12.29.0

packages:

  '@pnpm/exe.android-arm64@12.29.0':
    resolution: {integrity: sha512-ZmPIJSxTwkYLwBTkxkv41jKaNUFL9+0u1rTSrYs+PJo+WJGYQ58LJhMZhaqFWmItcf+yczBevOAVb/FfNPe2Yw==}
    cpu: [arm64]
    os: [android]

---
lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      estree-walker:
        specifier: ^2.0.2
        version: 2.0.2

packages:

  estree-walker@2.0.2:
    resolution: {integrity: sha512-Rfkk/Mp/DL7JVje3u18FxFujQlTNR2q6QfMSMB7AvCBx91NGj/ba3kCfza0f6dVDbw7YlRf/nDrn7pQrCCyQ/w==}

snapshots:

  estree-walker@2.0.2: {}
`;

/** facebook/react yarn.lock: npm aliases and a local link: package. */
const REACT_YARN_LOCK = `# yarn lockfile v1


"eslint-plugin-react-internal@link:./scripts/eslint-rules":
  version "0.0.0"

"eslint-v9@npm:eslint@^9.0.0":
  version "9.0.0"
  resolved "https://registry.yarnpkg.com/eslint/-/eslint-9.0.0.tgz#6270548758e390343f78c8afd030566d86927d40"
  integrity sha512-IMryZ5SudxzQvuod6rUdIUz29qFItWx281VhtFVc2Psy/ZhlCeD/5DT6lBIJ4H3G+iamGJoTln1v+QSuPw0p7Q==

"scheduler-0-13@npm:scheduler@0.13.0":
  version "0.13.0"
  resolved "https://registry.yarnpkg.com/scheduler/-/scheduler-0.13.0.tgz#e701f62e1b3e78d2bbb264046d4e7260f12184dd"
  integrity sha512-w7aJnV30jc7OsiZQNPVmBc+HooZuvQZIZIShKutC3tnMFMkcwVN9CZRRSSNw03OnSCKmEkK8usmwcw6dqBaLzw==
`;

const purls = (name: string, content: string) => parseProject([{ name, content }]).components.map((c) => c.purl);

describe("excerpts of real lock files", () => {
  test("pnpm lock with two YAML documents lists the project's packages only", () => {
    const p = parseProject([{ name: "pnpm-lock.yaml", content: VUE_PNPM_LOCK }]);
    expect(p.warnings).toEqual([]);
    expect(p.components.map((c) => c.purl)).toEqual(["pkg:npm/estree-walker@2.0.2"]);
    expect(p.direct).toEqual(["pkg:npm/estree-walker@2.0.2"]);
  });

  test("invalid pnpm lock is reported", () => {
    expect(parseProject([{ name: "pnpm-lock.yaml", content: "packages: {a: [" }]).warnings[0]).toContain("pnpm-lock.yaml");
  });

  test("yarn v1 aliases resolve to the real package and local links are left out", () => {
    expect(purls("yarn.lock", REACT_YARN_LOCK)).toEqual(["pkg:npm/eslint@9.0.0", "pkg:npm/scheduler@0.13.0"]);
  });

  test("package.json aliases resolve to the real package and mark it as direct", () => {
    const pkg = JSON.stringify({ devDependencies: { "eslint-v9": "npm:eslint@^9.0.0", "scheduler-0-13": "npm:scheduler@0.13.0" } });
    expect(purls("package.json", pkg)).toEqual(["pkg:npm/eslint@9.0.0", "pkg:npm/scheduler@0.13.0"]);
    const both = parseProject([
      { name: "package.json", content: pkg },
      { name: "yarn.lock", content: REACT_YARN_LOCK },
    ]);
    expect([...both.direct].sort()).toEqual(["pkg:npm/eslint@9.0.0", "pkg:npm/scheduler@0.13.0"]);
  });

  test("two versions of one package, one of them aliased, are both direct", () => {
    const pkg = { name: "package.json", content: JSON.stringify({ devDependencies: { eslint: "^8.0.0", "eslint-v9": "npm:eslint@^9.0.0" } }) };
    const yarn = 'eslint@^8.0.0:\n  version "8.57.1"\n\n"eslint-v9@npm:eslint@^9.0.0":\n  version "9.0.0"\n';
    const berry =
      '__metadata:\n  version: 8\n\n"eslint@npm:^8.0.0":\n  version: 8.57.1\n  resolution: "eslint@npm:8.57.1"\n\n"eslint-v9@npm:eslint@^9.0.0":\n  version: 9.0.0\n  resolution: "eslint@npm:9.0.0"\n';
    const npm1 = JSON.stringify({ lockfileVersion: 1, dependencies: { eslint: { version: "8.57.1" }, "eslint-v9": { version: "npm:eslint@9.0.0" } } });
    for (const [name, content] of [["yarn.lock", yarn], ["yarn.lock", berry], ["package-lock.json", npm1]]) {
      const p = parseProject([pkg, { name, content }]);
      expect([...p.direct].sort()).toEqual(["pkg:npm/eslint@8.57.1", "pkg:npm/eslint@9.0.0"]);
    }
  });

  test("pnpm v5 packages with peer dependencies keep their real name and version", () => {
    const content = "lockfileVersion: 5.4\ndependencies:\n  react-dom: 18.2.0_react@18.2.0\n  '@scope/x': 1.0.0_@babel+core@7.0.0\n  old: 2.0.0_abc123\npackages:\n  /react-dom/18.2.0_react@18.2.0:\n    resolution: {integrity: sha512-AAAA}\n  /@scope/x/1.0.0_@babel+core@7.0.0:\n    resolution: {integrity: sha512-AAAA}\n  /old/2.0.0_abc123:\n    resolution: {integrity: sha512-AAAA}\n";
    const expected = ["pkg:npm/%40scope/x@1.0.0", "pkg:npm/old@2.0.0", "pkg:npm/react-dom@18.2.0"];
    expect(purls("pnpm-lock.yaml", content).sort()).toEqual(expected);
    expect(parseProject([{ name: "pnpm-lock.yaml", content }]).direct.sort()).toEqual(expected);
  });

  test("pnpm aliases are marked as direct", () => {
    const lock = (entry: string, pkg: string) =>
      `lockfileVersion: '${pkg.startsWith("/") ? "6.0" : "9.0"}'\nimporters:\n  .:\n    devDependencies:\n      eslint:\n        specifier: ^8.0.0\n        version: 8.57.1\n      eslint-v9:\n        specifier: npm:eslint@^9.0.0\n        version: ${entry}\npackages:\n  ${pkg.startsWith("/") ? "/" : ""}eslint@8.57.1:\n    resolution: {integrity: sha512-AAAA}\n  ${pkg}:\n    resolution: {integrity: sha512-AAAA}\n`;
    for (const content of [lock("eslint@9.0.0", "eslint@9.0.0"), lock("/eslint@9.0.0", "/eslint@9.0.0")]) {
      expect(parseProject([{ name: "pnpm-lock.yaml", content }]).direct.sort()).toEqual(["pkg:npm/eslint@8.57.1", "pkg:npm/eslint@9.0.0"]);
    }
  });

  test("aliases without a version resolve to the real package", () => {
    expect(purls("yarn.lock", '"foo@npm:eslint":\n  version "9.0.0"\n\n"bar@npm:@babel/core":\n  version "7.0.0"\n')).toEqual([
      "pkg:npm/%40babel/core@7.0.0",
      "pkg:npm/eslint@9.0.0",
    ]);
  });

  test("yarn v1 keeps local tarballs and reports skipped local folders", () => {
    const p = parseProject([
      { name: "yarn.lock", content: '"lodash@file:./vendor/lodash-4.17.20.tgz":\n  version "4.17.20"\n\n"local@file:packages/local":\n  version "0.0.0"\n' },
    ]);
    expect(p.components.map((c) => c.purl)).toEqual(["pkg:npm/lodash@4.17.20"]);
    expect(p.warnings.join()).toContain("local: local folder");
  });

  test("package-lock v1 aliases resolve to the real package", () => {
    const lock = JSON.stringify({ lockfileVersion: 1, dependencies: { "scheduler-0-13": { version: "npm:scheduler@0.13.0" } } });
    expect(purls("package-lock.json", lock)).toEqual(["pkg:npm/scheduler@0.13.0"]);
  });
});
