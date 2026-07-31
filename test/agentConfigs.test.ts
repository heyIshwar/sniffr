import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { findPlaintextEnv } from "../src/probes/agentConfigs.js";

describe("agent-configs plaintext env", () => {
  it("flags plaintext keys in mcpServers.env", () => {
    const json = JSON.stringify({
      mcpServers: {
        slack: {
          command: "npx",
          env: {
            SLACK_BOT_TOKEN: "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
            HOME: "${HOME}",
          },
        },
      },
    });
    const hits = findPlaintextEnv(json, ".mcp.json");
    assert.ok(hits.some((h) => h.meta?.envKey === "SLACK_BOT_TOKEN"));
    assert.ok(!hits.some((h) => h.meta?.envKey === "HOME"));
  });

  it("skips ${VAR} refs", () => {
    const json = JSON.stringify({
      mcpServers: {
        github: { env: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } },
      },
    });
    assert.equal(findPlaintextEnv(json, ".mcp.json").length, 0);
  });
});
