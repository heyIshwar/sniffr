import type { DB, FindingRow } from "../db.js";
import { findingsForScan, getConfig } from "../db.js";
import { grade } from "../scorer.js";
import type { Severity } from "../types.js";
import { SEVERITY_ORDER } from "../types.js";
import { loadRules } from "../rules.js";

export interface ReportAction {
  type: "chmod" | "rotate" | "manual";
  target: string;
  command?: string;
  auto: boolean;
}

export interface ScanReport {
  $schema: "sniffr/report/v1";
  scan: {
    id: number;
    startedAt: string;
    finishedAt?: string;
    root: string;
    scope: { profile: string; roots: string[]; excludes: string[] };
    probes: string[];
    host: string;
    os: string;
    flavor: string;
    filesScanned?: number;
  };
  posture: {
    score: number;
    grade: string;
    counts: Record<string, number>;
  };
  categories: { name: string; score: number; count: number }[];
  findings: {
    fingerprint: string;
    probeId: string;
    severity: string;
    title: string;
    resource: string;
    line?: number;
    evidenceMasked: string;
    remediation: string;
    status: string;
    confidence?: number;
    verification?: { state: string; checkedAt?: string };
    meta?: Record<string, unknown>;
  }[];
  artifacts: { html?: string; db?: string; md?: string };
  actions: ReportAction[];
}

function buildActions(rows: FindingRow[]): ReportAction[] {
  const actions: ReportAction[] = [];
  for (const r of rows) {
    if (r.probe_id === "perms" || (r.probe_id === "agent-configs" && r.meta?.includes("perms"))) {
      actions.push({
        type: "chmod",
        target: r.resource,
        command: `chmod 600 "${r.resource}"`,
        auto: true,
      });
    } else if (r.probe_id === "secrets" || r.probe_id === "agent-configs") {
      actions.push({
        type: "rotate",
        target: `${r.title} in ${r.resource}`,
        auto: false,
      });
    } else if (r.probe_id === "git-expose") {
      actions.push({
        type: "manual",
        target: r.resource,
        command: `git rm --cached "${r.resource}"`,
        auto: false,
      });
    }
  }
  return actions;
}

export function buildReport(
  db: DB,
  scanId: number,
  extras?: { filesScanned?: number; dbPath?: string }
): ScanReport {
  const s = db.prepare("SELECT * FROM scans WHERE id=?").get(scanId) as any;
  const rows = findingsForScan(db, scanId);
  let scope = { profile: "project", roots: [s.root], excludes: [] as string[] };
  if (s.scope_json) {
    try {
      scope = JSON.parse(s.scope_json);
    } catch {
      /* keep default */
    }
  }
  const cats = db
    .prepare("SELECT category,score,count FROM posture WHERE scan_id=? ORDER BY score")
    .all(scanId) as { category: string; score: number; count: number }[];

  return {
    $schema: "sniffr/report/v1",
    scan: {
      id: scanId,
      startedAt: s.started_at,
      finishedAt: s.finished_at ?? undefined,
      root: s.root,
      scope,
      probes: (s.probes_run || "").split(",").filter(Boolean),
      host: s.host,
      os: s.os,
      flavor: s.flavor || "node",
      filesScanned: extras?.filesScanned,
    },
    posture: {
      score: s.posture_score ?? 0,
      grade: grade(s.posture_score ?? 0),
      counts: {
        critical: s.crit ?? 0,
        high: s.high ?? 0,
        medium: s.med ?? 0,
        low: s.low ?? 0,
        info: s.info ?? 0,
      },
    },
    categories: cats.map((c) => ({ name: c.category, score: c.score, count: c.count })),
    findings: rows.map((r) => ({
      fingerprint: r.fingerprint,
      probeId: r.probe_id,
      severity: r.severity,
      title: r.title,
      resource: r.resource,
      line: r.line ?? undefined,
      evidenceMasked: r.evidence_masked,
      remediation: r.remediation,
      status: r.status,
      confidence: r.confidence ?? undefined,
      verification: r.verified
        ? { state: r.verified, checkedAt: r.verified_at ?? undefined }
        : undefined,
      meta: r.meta ? JSON.parse(r.meta) : undefined,
    })),
    artifacts: {
      html: getConfig(db, "render.html") === "true" ? getConfig(db, "render.html.path") : undefined,
      md: getConfig(db, "render.md") === "true" ? getConfig(db, "render.md.path") : undefined,
      db: extras?.dbPath,
    },
    actions: buildActions(rows),
  };
}

export function severityAtOrAbove(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER.indexOf(severity) <= SEVERITY_ORDER.indexOf(threshold);
}

export function countAtOrAbove(counts: Record<string, number>, threshold: Severity): number {
  const idx = SEVERITY_ORDER.indexOf(threshold);
  let n = 0;
  for (let i = 0; i <= idx; i++) n += counts[SEVERITY_ORDER[i]] || 0;
  return n;
}

export function reportToMd(report: ScanReport): string {
  let md = `# sniffr report\n\n**Posture:** ${report.posture.score}/100 (${report.posture.grade})  \n`;
  md += `**Host:** ${report.scan.host} (${report.scan.os})  \n**Scope:** \`${report.scan.root}\`  \n**Findings:** ${report.findings.length}\n\n`;
  md += `| Sev | Title | Resource | Evidence | Conf |\n|---|---|---|---|---|\n`;
  for (const r of report.findings)
    md += `| ${r.severity} | ${r.title} | \`${r.resource}${r.line ? ":" + r.line : ""}\` | \`${r.evidenceMasked}\` | ${r.confidence ?? ""} |\n`;
  return md;
}

export function reportToSarif(report: ScanReport): string {
  const pack = loadRules();
  const ruleMap = new Map(pack.rules.map((r) => [r.id, r]));
  const usedRuleIds = new Set<string>();
  for (const f of report.findings) {
    const rid = String(f.meta?.ruleId || f.probeId);
    usedRuleIds.add(rid);
  }

  const rules = [...usedRuleIds].map((id) => {
    const r = ruleMap.get(id);
    return {
      id,
      name: r?.id || id,
      shortDescription: { text: r ? `${r.provider} ${r.category}` : id },
      fullDescription: {
        text: r
          ? `Detects ${r.provider} ${r.category} (${r.severity})`
          : `sniffr probe ${id}`,
      },
      defaultConfiguration: {
        level:
          r?.severity === "critical" || r?.severity === "high"
            ? "error"
            : r?.severity === "medium"
              ? "warning"
              : "note",
      },
      properties: {
        tags: r?.tags || ["security", "secrets"],
        precision: "high",
        "security-severity": r?.severity || "medium",
      },
    };
  });

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "sniffr",
              version: "1.0.0",
              informationUri: "https://github.com/heyIshwar/sniffr",
              rules,
            },
          },
          results: report.findings.map((r) => {
            const ruleId = String(r.meta?.ruleId || r.probeId);
            return {
              ruleId,
              level:
                r.severity === "critical" || r.severity === "high"
                  ? "error"
                  : r.severity === "medium"
                    ? "warning"
                    : "note",
              message: { text: `${r.title} — ${r.evidenceMasked}` },
              partialFingerprints: { sniffrFingerprint: r.fingerprint },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: r.resource },
                    region: { startLine: r.line || 1 },
                  },
                },
              ],
              properties: {
                confidence: r.confidence,
                verification: r.verification?.state,
              },
            };
          }),
        },
      ],
    },
    null,
    2
  );
}
