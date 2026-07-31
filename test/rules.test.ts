import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { loadRules, resetRulesCache } from "../src/rules.js";
import { scanText } from "../src/probes/secrets.js";

const here = dirname(fileURLToPath(import.meta.url));
const samples = JSON.parse(
  readFileSync(join(here, "fixtures", "rule-samples.json"), "utf8")
) as Record<string, { true: string[]; false: string[] }>;

resetRulesCache();
const pack = loadRules();

describe("rules pack", () => {
  it("loads v2 schema with many rules", () => {
    assert.equal(pack.schema, "sniffr-rules/v2");
    assert.ok(pack.rules.length >= 80, `expected >=80 rules, got ${pack.rules.length}`);
  });

  it("every rule has a fixture sample", () => {
    const missing = pack.rules.filter((r) => !samples[r.id]);
    assert.deepEqual(
      missing.map((r) => r.id),
      [],
      `rules missing fixtures: ${missing.map((r) => r.id).join(", ")}`
    );
  });

  it("no orphan fixtures", () => {
    const ids = new Set(pack.rules.map((r) => r.id));
    const orphans = Object.keys(samples).filter((id) => !ids.has(id));
    assert.deepEqual(orphans, []);
  });
});

describe("per-rule detection", () => {
  for (const rule of pack.rules) {
    const fix = samples[rule.id];
    if (!fix) continue;

    it(`${rule.id} catches true samples`, () => {
      for (const line of fix.true) {
        const hits = scanText(line, `fixture/${rule.id}.env`);
        const match = hits.find((h) => h.meta?.ruleId === rule.id);
        assert.ok(
          match,
          `${rule.id} should match: ${line.slice(0, 80)}\n got: ${hits.map((h) => h.meta?.ruleId).join(",") || "none"}`
        );
      }
    });

    it(`${rule.id} rejects false samples`, () => {
      for (const line of fix.false) {
        const hits = scanText(line, `fixture/${rule.id}.env`);
        const match = hits.find((h) => h.meta?.ruleId === rule.id);
        assert.equal(
          match,
          undefined,
          `${rule.id} should NOT match: ${line.slice(0, 80)}`
        );
      }
    });
  }
});
