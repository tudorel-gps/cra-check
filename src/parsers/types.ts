export type Ecosystem = "npm" | "pypi" | "golang" | "cargo" | "composer" | "maven" | "gem";

export interface Hash {
  alg: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" | "MD5";
  content: string; // lowercase hex
}

export interface Component {
  /** Package name as used by the ecosystem (for maven: "group:artifact"). */
  name: string;
  /** Maven groupId / composer vendor / go module path prefix, when meaningful. */
  group?: string;
  version: string;
  ecosystem: Ecosystem;
  purl: string;
  /** SPDX license expression or free-text names, if known from the manifest. */
  licenses: string[];
  hashes: Hash[];
  supplier?: string;
  scope?: "required" | "optional"; // optional = dev/test dependency
  /** True if the package is a direct dependency of the product. */
  direct?: boolean;
  /** True if the version could not be pinned (e.g. range in requirements.txt). */
  unresolved?: boolean;
  /** purls of components this one depends on. */
  dependsOn: string[];
}

export interface ParseResult {
  ecosystem: Ecosystem;
  file: string;
  components: Component[];
  /** purls of direct dependencies, if the manifest tells us. */
  direct?: string[];
  /** Root package info if the manifest declares it (package.json, Cargo, composer...). */
  root?: { name?: string; version?: string; supplier?: string; licenses?: string[] };
  warnings: string[];
  /** Purl a package.json entry was locked to, for lock files that record it. */
  findDirect?: (alias: string, range: string) => string | undefined;
}

export interface InputFile {
  name: string; // file name or relative path
  content: string;
}

export class ParseError extends Error {
  constructor(
    public file: string,
    message: string,
  ) {
    super(`${file}: ${message}`);
  }
}
