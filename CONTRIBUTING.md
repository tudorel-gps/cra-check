# Contributing to cra-check

Thanks for helping! `cra-check` is the free, MIT-licensed CLI of the CRA Ready project. It generates a CycloneDX SBOM from your dependency manifests, checks components against OSV.dev and prints a CRA checklist.

## Development setup

```bash
git clone https://github.com/tudorel-gps/cra-check.git
cd cra-check
npm ci
npm run build                  # TypeScript to dist/
node dist/bin.js . --offline
npm test                       # vitest
```

Node.js 20+ is required. No global tooling besides npm.

## What to contribute

- **New parser or better edge cases** for an existing manifest format. Test with a real-world lock file in `tests/fixtures/`.
- **Bug reports** with the file that failed and the exact command.
- **Docs** - README clarity, examples.
- **Performance** - parsing large lock files (5000+ components).

Please open an issue before a large change so we can agree on the approach.

## Code style

- TypeScript, strict mode, no new runtime dependency without discussion (the package intentionally has only three small ones: `yaml`, `smol-toml`, `fast-xml-parser`).
- Add a test for every parser change. Fixtures live in `tests/fixtures`.
- Keep the CLI output readable and free of hype.

## Tests

```bash
npm test
```

Tests that download real projects and call OSV.dev are opt-in: `CRA_LIVE=1 npm test`.

## Pull request checklist

- [ ] `npm run build && npm test` pass
- [ ] New behaviour is tested
- [ ] README/docs updated if the CLI surface changed
- [ ] No secrets, tokens or customer data in the diff

## License

Contributions are accepted under the MIT license (see `LICENSE`). You keep your copyright; by submitting a PR you agree it can be distributed under the project license.

## Security issues

Please do not open a public issue for vulnerabilities - use the security contact in `SECURITY.md` or the CRA Ready `security.txt`.
