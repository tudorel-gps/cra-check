# Contributing to cra-check

Thanks for helping! `cra-check` is the free, MIT-licensed CLI of the CRA Ready project. It generates a CycloneDX SBOM from your dependency manifests, checks components against OSV.dev and prints a CRA checklist.

## Development setup

The CLI lives in `packages/cra-check` of the monorepo:

```bash
git clone https://github.com/tudorel-gps/cra-ready.git
cd cra-ready
npm install
npx tsc -p packages/cra-check/tsconfig.json   # build to packages/cra-check/dist
node packages/cra-check/dist/bin.js . --offline
npm test                                      # vitest, includes packages/cra-check/tests
```

Node.js 20+ is required. No global tooling besides npm.

## What to contribute

- **New parser or better edge cases** for an existing manifest format. Test with a real-world lock file in `fixtures/`.
- **Bug reports** with the file that failed and the exact command.
- **Docs** - README clarity, examples.
- **Performance** - parsing large lock files (5000+ components).

Please open an issue before a large change so we can agree on the approach.

## Code style

- TypeScript, strict mode, no new runtime dependency without discussion (the package intentionally has only three small ones: `yaml`, `smol-toml`, `fast-xml-parser`).
- Add a test for every parser change. Fixtures live in `/fixtures` at the repo root.
- Keep the CLI output readable and free of hype.

## Tests

```bash
npm test                              # everything
npx vitest run packages/cra-check/tests  # just the CLI
```

Tests that call the real OSV.dev/GitHub APIs are opt-in: `LIVE=1 npx vitest run tests/live-qa.test.ts`.

## Pull request checklist

- [ ] `npm run lint && npm run typecheck && npm test` pass
- [ ] New behaviour is tested
- [ ] README/docs updated if the CLI surface changed
- [ ] No secrets, tokens or customer data in the diff

## License

Contributions are accepted under the MIT license (see `LICENSE`). You keep your copyright; by submitting a PR you agree it can be distributed under the project license.

## Security issues

Please do not open a public issue for vulnerabilities - use the security contact in `SECURITY.md` or the CRA Ready `security.txt`.
