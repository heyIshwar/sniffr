import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { score, grade } from "../src/scorer.js";
import type { Finding } from "../src/types.js";

function f(sev: Finding["severity"], verified?: boolean): Finding {
  return {
    probeId: "secrets",
    category: "AI Key",
    severity: sev,
    title: "t",
    resource: "a.ts",
    evidenceMasked: "x…y",
    remediation: "r",
    fingerprint: Math.random().toString(16).slice(2, 18),
    verification: verified ? { state: "verified", checkedAt: new Date().toISOString() } : undefined,
  };
}

describe("scorer", () => {
  it("empty = 100 Strong", () => {
    const r = score([]);
    assert.equal(r.score, 100);
    assert.equal(grade(r.score), "Strong");
  });

  it("critical bites hard", () => {
    const r = score([f("critical")]);
    assert.ok(r.score < 70);
    assert.equal(r.counts.critical, 1);
  });

  it("verified findings weigh more", () => {
    const plain = score([f("high")]).score;
    const live = score([f("high", true)]).score;
    assert.ok(live < plain, `verified ${live} should be < plain ${plain}`);
  });

  it("grades", () => {
    assert.equal(grade(95), "Strong");
    assert.equal(grade(80), "Good");
    assert.equal(grade(60), "Weak");
    assert.equal(grade(40), "Poor");
    assert.equal(grade(10), "Critical");
  });
});
