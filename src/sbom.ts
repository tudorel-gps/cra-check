import { randomUUID } from "node:crypto";
import type { Component } from "./parsers/types";
import { isSpdxExpression, toSpdxId } from "./licenses";

export const TOOL_NAME = "cra-check";
/** Keep in sync with package.json (shown in --version and in the SBOM tool metadata). */
export const TOOL_VERSION = "0.1.2";
export const SPEC_VERSION = "1.5";

export interface SbomInput {
  product: { name: string; version?: string; supplier?: string; licenses?: string[] };
  components: Component[];
  direct: string[];
  timestamp?: string;
  serial?: string;
}

type CdxLicense = { license: { id: string } | { name: string } } | { expression: string };

function cdxLicenses(licenses: string[]): CdxLicense[] | undefined {
  if (!licenses.length) return undefined;
  if (licenses.length === 1 && isSpdxExpression(licenses[0])) return [{ expression: licenses[0] }];
  return licenses.map((l) => {
    const id = toSpdxId(l);
    return id ? { license: { id } } : { license: { name: l.slice(0, 200) } };
  }) as CdxLicense[];
}

function splitName(c: Component): { group?: string; name: string } {
  if (c.ecosystem === "npm" && c.name.startsWith("@")) {
    const [g, n] = c.name.split("/");
    return { group: g, name: n };
  }
  if (c.ecosystem === "maven") {
    const [g, n] = c.name.split(":");
    return { group: g, name: n };
  }
  if (c.ecosystem === "composer" && c.name.includes("/")) {
    const [g, n] = c.name.split("/");
    return { group: g, name: n };
  }
  return { name: c.name };
}

const ROOT_REF = "root-component";

/** CycloneDX 1.5 JSON. Only derived data: no file contents, no paths. */
export function toCycloneDx(input: SbomInput) {
  const timestamp = input.timestamp ?? new Date().toISOString();
  const rootLic = cdxLicenses(input.product.licenses ?? []);
  const root = {
    type: "application",
    "bom-ref": ROOT_REF,
    name: input.product.name || "unnamed-product",
    ...(input.product.version ? { version: input.product.version } : {}),
    ...(input.product.supplier ? { supplier: { name: input.product.supplier } } : {}),
    ...(rootLic ? { licenses: rootLic } : {}),
  };
  const components = input.components.map((c) => {
    const { group, name } = splitName(c);
    const lic = cdxLicenses(c.licenses);
    return {
      type: "library",
      "bom-ref": c.purl,
      ...(c.supplier ? { supplier: { name: c.supplier } } : {}),
      ...(group ? { group } : {}),
      name,
      ...(c.version ? { version: c.version } : {}),
      scope: c.scope === "optional" ? "optional" : "required",
      ...(c.hashes.length ? { hashes: c.hashes.map((h) => ({ alg: h.alg, content: h.content })) } : {}),
      ...(lic ? { licenses: lic } : {}),
      purl: c.purl,
      ...(c.unresolved ? { properties: [{ name: "cra-check:version-unresolved", value: "true" }] } : {}),
    };
  });
  const refs = new Set(input.components.map((c) => c.purl));
  const dependencies = [
    { ref: ROOT_REF, dependsOn: input.direct.filter((d) => refs.has(d)) },
    ...input.components.map((c) => ({ ref: c.purl, dependsOn: c.dependsOn.filter((d) => refs.has(d)) })),
  ];
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.5.schema.json",
    bomFormat: "CycloneDX",
    specVersion: SPEC_VERSION,
    serialNumber: `urn:uuid:${input.serial ?? randomUUID()}`,
    version: 1,
    metadata: {
      timestamp,
      lifecycles: [{ phase: "build" }],
      tools: { components: [{ type: "application", name: TOOL_NAME, version: TOOL_VERSION }] },
      component: root,
      ...(input.product.supplier ? { supplier: { name: input.product.supplier } } : {}),
    },
    components,
    dependencies,
  };
}

export type CycloneDxDocument = ReturnType<typeof toCycloneDx>;
