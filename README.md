# cra-check

Part of the [Tefitzco tools](https://tefitzco.com). Web version: [CRA Ready](https://cra.tefitzco.com).

Free, open-source CLI to check your dependencies for the EU **Cyber Resilience Act** (Regulation (EU) 2024/2847):

- generates a **CycloneDX 1.5 SBOM** from your lock files,
- checks every component against **OSV.dev** for known vulnerabilities,
- lists **licenses** with copyleft/unknown flags,
- prints a short **CRA checklist** of the things a tool cannot check for you.

Runs locally. Nothing is uploaded: only package names and versions go to OSV.dev, and you can skip even that with `--offline`.

> **Not legal advice.** It is an information tool that helps you prepare for CRA compliance. Verify everything against the official text of the regulation.

## Quick start

```bash
npx @tefitzco/cra-check .
```

or globally:

```bash
npm install -g @tefitzco/cra-check
cra-check ./my-project
```

> The unscoped npm name `cra-check` is already taken by an unrelated package, hence the `@tefitzco` scope. The command stays `cra-check`.

Example output:

```
cra-check 0.1.0 - CRA dependency check

Scanned 2 file(s) in /work/my-app (npm)
  package-lock.json  6 component(s)

Components 6 (3 direct)
Licenses   MIT 5, Apache-2.0 1
Vulnerabilities 2 finding(s): HIGH 1, MEDIUM 1 (OSV.dev)
  HIGH     7.2  GHSA-35jh-r3h4-6jhm  lodash@4.17.20  -> fixed in 4.17.21

SBOM /work/my-app/sbom.cdx.json (CycloneDX 1.5, 6 components)

CRA items this tool cannot check for you:
  [ ] Determine CRA scope and product category (Art. 2, Art. 7, Annex III-IV)
  [ ] Cybersecurity risk assessment, documented (Art. 13(2)-(3))
  ...
```

## Supported files

`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `go.mod`, `go.sum`, `Cargo.lock`, `composer.lock`, `pom.xml`, `Gemfile.lock`.

Lock files win over manifests, exactly like in the CRA Ready web app. Monorepos are scanned recursively (`node_modules`, `.git`, `vendor`, `dist`, `build`, `target`, virtualenvs etc. are skipped).

## Options

```
cra-check [path] [options]

--sbom <file>     Write the CycloneDX SBOM to <file> (default: sbom.cdx.json)
--no-sbom         Do not write an SBOM file
--offline         Skip the OSV.dev lookup
--fail-on <sev>   Exit with code 2 on findings at or above this severity
                  (critical | high | medium | low | none)
--json            Machine-readable report
--exclude <dir>   Skip an additional directory (repeatable)
--no-color        Plain text output
```

Exit codes: `0` success, `1` usage or scan error, `2` findings at or above `--fail-on`.

Malicious-package advisories (`MAL-...`) count as critical. Other advisories without a severity, such as many Rust ones, are listed as `UNKNOWN` and do not trigger `--fail-on`. If OSV.dev cannot be reached, `--fail-on` does not fail the run; a warning says the check is incomplete.

## CI usage

Use the companion GitHub Action:

```yaml
- uses: tudorel-gps/cra-check-action@v1
  with:
    path: .
    fail-on: critical
```

See [`cra-check-action`](https://github.com/tudorel-gps/cra-check-action) for all inputs.

## Privacy

- Manifests are read from disk and parsed in memory.
- Only purls (package name + version) are sent to `api.osv.dev`.
- The SBOM is written locally, never uploaded.
- No telemetry, no accounts.

## Development

```bash
npm install
npm run build      # tsc -> dist
npm test           # vitest
CRA_LIVE=1 npm test   # also scan real projects with the real OSV.dev (network)
```

## License

MIT
