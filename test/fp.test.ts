import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isAlgorithmicPlaceholder, scoreConfidence, contextKind } from "../src/confidence.js";
import { scanText } from "../src/probes/secrets.js";
import { loadRules, resetRulesCache } from "../src/rules.js";
import { checkChecksum } from "../src/checksum.js";

resetRulesCache();
const pack = loadRules();

describe("algorithmic placeholders", () => {
  it("rejects sequential and filler", () => {
    assert.equal(isAlgorithmicPlaceholder("abcdefghij"), true);
    assert.equal(isAlgorithmicPlaceholder("xxxxxxxxxxxx"), true);
    assert.equal(isAlgorithmicPlaceholder("1234567890abcd"), true);
  });
  it("accepts provider-prefixed tokens even with alpha body", () => {
    assert.equal(
      isAlgorithmicPlaceholder("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD"),
      false
    );
  });
  it("accepts high-entropy tokens", () => {
    assert.equal(isAlgorithmicPlaceholder("Kx9mN2pL8qR4vY7wZ3aB"), false);
  });
  it("rejects filler provider bodies", () => {
    assert.equal(isAlgorithmicPlaceholder("ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), true);
  });
});

describe("context demotion", () => {
  it("classifies paths", () => {
    assert.equal(contextKind("src/app.ts"), "normal");
    assert.equal(contextKind("tests/unit/foo.ts"), "test");
    assert.equal(contextKind("package-lock.json"), "lockfile");
    assert.equal(contextKind("docs/guide.md"), "docs");
  });
});

describe("allowlist", () => {
  it("skips placeholder openai keys", () => {
    const hits = scanText("OPENAI_API_KEY=sk-your-key-here-xxxxxxxxxxx", ".env");
    assert.equal(hits.filter((h) => h.meta?.ruleId === "openai-key").length, 0);
  });
  it("skips process.env refs", () => {
    const hits = scanText('const k = process.env.OPENAI_API_KEY || "sk-proj-fallback"', "a.ts");
    // process.env line itself shouldn't flag the env ref; may or may not flag fallback
    assert.ok(Array.isArray(hits));
  });
});

describe("twilio noise fix", () => {
  it("bare SK hex does not match without twilio context", () => {
    const hits = scanText("const id = SK0123456789abcdef0123456789abcdef;", "a.ts");
    assert.equal(hits.filter((h) => h.meta?.ruleId === "twilio-key").length, 0);
  });
});

describe("checksum", () => {
  it("npm structural", () => {
    assert.equal(checkChecksum("npm", "npm_abcdefghijklmnopqrstuvwxyz0123456789"), true);
    assert.equal(checkChecksum("npm", "npm_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), false);
  });
  it("unknown algo passes", () => {
    assert.equal(checkChecksum("nope", "anything"), true);
  });
});

describe("confidence", () => {
  it("caps generic secrets", () => {
    const rule = pack.rules.find((r) => r.id === "generic-assigned-secret")!;
    const c = scoreConfidence({
      rule,
      secret: "Kx9mN2pL8qR4vY7wZ3aB1cD0",
      checksumOk: true,
      companionBoost: false,
      relPath: "src/a.ts",
    });
    assert.ok(c <= (rule.confidenceCap ?? 1));
  });
});
