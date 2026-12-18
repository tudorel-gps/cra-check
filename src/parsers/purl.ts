import type { Ecosystem } from "./types";

/** Percent-encode a purl segment per the purl spec (keeps a few safe chars). */
function enc(s: string): string {
  return encodeURIComponent(s).replace(/%3A/gi, ":");
}

export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

/**
 * Build a Package URL (https://github.com/package-url/purl-spec).
 * `name` for maven is "group:artifact", for composer "vendor/package",
 * for npm may include a scope "@scope/name", for golang the module path.
 */
export function makePurl(ecosystem: Ecosystem, name: string, version?: string): string {
  const v = version ? `@${enc(version)}` : "";
  switch (ecosystem) {
    case "npm": {
      if (name.startsWith("@")) {
        const [scope, pkg] = name.split("/");
        return `pkg:npm/${enc(scope)}/${enc(pkg)}${v}`;
      }
      return `pkg:npm/${enc(name)}${v}`;
    }
    case "pypi":
      return `pkg:pypi/${enc(normalizePypiName(name))}${v}`;
    case "golang": {
      const parts = name.split("/").map(enc);
      return `pkg:golang/${parts.join("/")}${v}`;
    }
    case "cargo":
      return `pkg:cargo/${enc(name)}${v}`;
    case "composer": {
      const [vendor, pkg] = name.toLowerCase().split("/");
      return pkg ? `pkg:composer/${enc(vendor)}/${enc(pkg)}${v}` : `pkg:composer/${enc(vendor)}${v}`;
    }
    case "maven": {
      const [group, artifact] = name.split(":");
      return `pkg:maven/${enc(group)}/${enc(artifact ?? "")}${v}`;
    }
    case "gem":
      return `pkg:gem/${enc(name)}${v}`;
  }
}

/** OSV ecosystem names, see https://ossf.github.io/osv-schema/#affectedpackage-field */
export const OSV_ECOSYSTEM: Record<Ecosystem, string> = {
  npm: "npm",
  pypi: "PyPI",
  golang: "Go",
  cargo: "crates.io",
  composer: "Packagist",
  maven: "Maven",
  gem: "RubyGems",
};

/** deps.dev system names (license enrichment). Missing = unsupported. */
export const DEPSDEV_SYSTEM: Partial<Record<Ecosystem, string>> = {
  npm: "npm",
  pypi: "pypi",
  golang: "go",
  cargo: "cargo",
  maven: "maven",
};
