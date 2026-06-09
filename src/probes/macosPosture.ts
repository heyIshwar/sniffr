import { execFileSync } from "node:child_process";
import type { Finding, Probe, ProbeContext, Severity } from "../types.js";
import { fingerprint } from "../util.js";

function sh(cmd: string, args: string[]): string {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8",
      timeout: 8000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch (e: any) {
    return (e?.stdout?.toString?.() || "").trim();
  }
}

interface Check {
  id: string;
  title: string;
  severity: Severity;
  ok: (out: string) => boolean;
  probe: () => string;
  remediation: string;
}

export const macosPostureProbe: Probe = {
  id: "macos-posture",
  category: "Encryption",
  platforms: ["darwin"],
  description: "FileVault, Gatekeeper, SIP and firewall posture",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    if (process.platform !== "darwin") return [];
    const checks: Check[] = [
      {
        id: "filevault",
        title: "FileVault disk encryption is OFF",
        severity: "high",
        probe: () => sh("fdesetup", ["status"]),
        ok: (o) => /On/i.test(o),
        remediation: "Enable FileVault: System Settings > Privacy & Security > FileVault, or sudo fdesetup enable.",
      },
      {
        id: "gatekeeper",
        title: "Gatekeeper is disabled",
        severity: "medium",
        probe: () => sh("spctl", ["--status"]),
        ok: (o) => /enabled/i.test(o),
        remediation: "Enable Gatekeeper: sudo spctl --master-enable.",
      },
      {
        id: "sip",
        title: "System Integrity Protection (SIP) is disabled",
        severity: "high",
        probe: () => sh("csrutil", ["status"]),
        ok: (o) => /enabled/i.test(o),
        remediation: "Re-enable SIP from Recovery: csrutil enable.",
      },
      {
        id: "firewall",
        title: "Application Firewall is off",
        severity: "medium",
        probe: () =>
          sh("defaults", ["read", "/Library/Preferences/com.apple.alf", "globalstate"]),
        ok: (o) => o === "1" || o === "2",
        remediation: "Turn on the firewall: System Settings > Network > Firewall.",
      },
    ];

    const findings: Finding[] = [];
    for (const c of checks) {
      const out = c.probe();
      if (!out) continue; // tool unavailable / no permission — skip silently
      if (c.ok(out)) continue;
      const fp = fingerprint("macos-posture", c.id);
      if (ctx.ignored.has(fp)) continue;
      findings.push({
        probeId: "macos-posture",
        category: "Encryption",
        severity: c.severity,
        title: c.title,
        resource: `macos:${c.id}`,
        evidenceMasked: out.split("\n")[0].slice(0, 80),
        remediation: c.remediation,
        fingerprint: fp,
      });
    }
    ctx.log(`  macos-posture: ${findings.length} posture issues`);
    return findings;
  },
};
