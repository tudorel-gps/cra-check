# Security policy

## Supported versions

The latest published version of `cra-check` receives fixes.

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue:

- Open a private advisory at https://github.com/tudorel-gps/cra-check/security/advisories/new, or
- Contact the CRA Ready security contact published at https://cra.tefitzco.com/.well-known/security.txt

Include the version, the command, the dependency file (sanitised) and what you expected. We acknowledge reports as fast as we can and credit you in the advisory if you wish.

## Scope

`cra-check` reads local files and only sends package purls to OSV.dev. Issues of interest include: malicious manifest content leading to code execution or path traversal, unexpected network requests, SBOM output that leaks local paths or secrets, and denial of service on huge lock files.

_This project is an information tool, not legal advice._
