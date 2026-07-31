import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { fingerprint, mask, entropy } from "../src/util.js";

describe("fingerprint", () => {
  it("is stable 16-hex", () => {
    const a = fingerprint("openai-key", ".env", "sk-proj-…AB");
    const b = fingerprint("openai-key", ".env", "sk-proj-…AB");
    assert.equal(a, b);
    assert.match(a, /^[0-9a-f]{16}$/);
  });
  it("changes with parts", () => {
    assert.notEqual(
      fingerprint("a", "b", "c"),
      fingerprint("a", "b", "d")
    );
  });
});

describe("mask", () => {
  it("keeps short head+tail", () => {
    const m = mask("sk-proj-abcdefghijklmnopqrstuvwxyz012345");
    assert.ok(m.includes("\u2026"));
    assert.ok(m.length < 20);
    assert.ok(!m.includes("abcdefghijklmnopqrstuvwxyz"));
  });
});

describe("entropy", () => {
  it("low for repeats", () => {
    assert.ok(entropy("aaaaaaaaaa") < 1);
  });
  it("high for random", () => {
    assert.ok(entropy("Kx9mN2pL8qR4vY7w") > 3.5);
  });
});
