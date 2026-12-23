import { describe, expect, test } from "vitest";
import { parseProject } from "../src/parsers";
import { summarizeVuln } from "../src/scan/osv";

const [component] = parseProject([{ name: "package.json", content: JSON.stringify({ dependencies: { "eslint-v9": "9.0.0" } }) }]).components;

describe("severity of advisories without a score", () => {
  test("malicious packages are critical", () => {
    expect(summarizeVuln({ id: "MAL-2025-653", summary: "Malicious code in eslint-v9 (npm)" }, component).severity).toBe("CRITICAL");
  });

  test("other advisories stay unknown", () => {
    expect(summarizeVuln({ id: "RUSTSEC-2026-0649" }, component).severity).toBe("UNKNOWN");
  });
});
