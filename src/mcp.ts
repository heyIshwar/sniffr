/**
 * sniffr MCP stdio server — exposes audit/findings/posture to agents.
 * Read-only by default; --allow-write enables ignore_add.
 * Never returns raw secrets — masked evidence only.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import {
  openDb,
  defaultDbPath,
  latestScanId,
  findingsForScan,
  getConfig,
  type DB,
} from "./db.js";
import { resolveScope } from "./scope.js";
import { runScan, resolveProbes } from "./scheduler.js";
import { buildReport } from "./render/json.js";
import { loadRules } from "./rules.js";

export interface McpOptions {
  dbPath?: string;
  allowWrite?: boolean;
}

function withDb<T>(dbPath: string, fn: (db: DB) => T): T {
  const db = openDb(dbPath);
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

function maskRows(rows: ReturnType<typeof findingsForScan>) {
  return rows.map((r) => ({
    fingerprint: r.fingerprint,
    probeId: r.probe_id,
    severity: r.severity,
    title: r.title,
    resource: r.resource,
    line: r.line,
    evidenceMasked: r.evidence_masked,
    remediation: r.remediation,
    status: r.status,
    verified: r.verified,
    confidence: r.confidence,
  }));
}

export async function startMcpServer(opts: McpOptions = {}): Promise<void> {
  const dbPath = opts.dbPath || defaultDbPath();
  const allowWrite = !!opts.allowWrite;

  const server = new Server(
    { name: "sniffr", version: "1.0.0" },
    { capabilities: { tools: {}, resources: {} } }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: "sniffr_audit",
        description: "Run sniffr audit on a directory (default cwd). Returns posture + findings (masked).",
        inputSchema: {
          type: "object",
          properties: {
            root: { type: "string", description: "Scan root (default cwd)" },
            scope: { type: "string", enum: ["project", "repo", "workspace", "dev"] },
            maxFiles: { type: "number" },
          },
        },
      },
      {
        name: "sniffr_findings",
        description: "Query findings from latest scan. Masked evidence only.",
        inputSchema: {
          type: "object",
          properties: {
            severity: { type: "string" },
            status: { type: "string" },
            verified: { type: "string" },
            probe: { type: "string" },
          },
        },
      },
      {
        name: "sniffr_posture",
        description: "Latest posture score and category breakdown.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "sniffr_rules_list",
        description: "List secret detection rules (id, provider, severity).",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "sniffr_ignore_add",
        description: "Baseline a fingerprint (requires --allow-write).",
        inputSchema: {
          type: "object",
          properties: {
            fingerprint: { type: "string" },
            reason: { type: "string" },
          },
          required: ["fingerprint"],
        },
      },
    ],
  }));

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [
      {
        uri: "sniffr://report/latest",
        name: "Latest sniffr report",
        mimeType: "application/json",
      },
    ],
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (req) => {
    if (req.params.uri !== "sniffr://report/latest") {
      throw new Error("unknown resource");
    }
    return withDb(dbPath, (db) => {
      const id = latestScanId(db);
      if (!id) {
        return {
          contents: [
            {
              uri: req.params.uri,
              mimeType: "application/json",
              text: JSON.stringify({ error: "no scans yet" }),
            },
          ],
        };
      }
      const report = buildReport(db, id, { dbPath });
      return {
        contents: [
          {
            uri: req.params.uri,
            mimeType: "application/json",
            text: JSON.stringify(report, null, 2),
          },
        ],
      };
    });
  });

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const name = req.params.name;
    const args = (req.params.arguments || {}) as Record<string, unknown>;

    if (name === "sniffr_rules_list") {
      const pack = loadRules();
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              pack.rules.map((r) => ({
                id: r.id,
                provider: r.provider,
                category: r.category,
                severity: r.severity,
                verifyProvider: r.verifyProvider,
              })),
              null,
              2
            ),
          },
        ],
      };
    }

    if (name === "sniffr_audit") {
      const root = String(args.root || process.cwd());
      // Safety: refuse $HOME unless explicitly requested via scope=dev
      const scope = resolveScope({
        root,
        profile: (args.scope as any) || "project",
      });
      const result = await withDb(dbPath, async (db) => {
        const enabled = getConfig(db, "enabled.probes") || "*";
        const probes = resolveProbes(undefined, enabled);
        const r = await runScan(db, {
          root,
          scope,
          probes,
          quiet: true,
          maxFiles: typeof args.maxFiles === "number" ? args.maxFiles : undefined,
        });
        const report = buildReport(db, r.scanId, { filesScanned: r.filesScanned, dbPath });
        return {
          posture: report.posture,
          findings: report.findings,
          scanId: r.scanId,
        };
      });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }

    if (name === "sniffr_findings") {
      return withDb(dbPath, (db) => {
        const id = latestScanId(db);
        if (!id) {
          return { content: [{ type: "text", text: JSON.stringify({ findings: [] }) }] };
        }
        let rows = findingsForScan(db, id);
        if (args.severity) rows = rows.filter((r) => r.severity === args.severity);
        if (args.status) rows = rows.filter((r) => r.status === args.status);
        if (args.verified) rows = rows.filter((r) => r.verified === args.verified);
        if (args.probe) rows = rows.filter((r) => r.probe_id === args.probe);
        return {
          content: [{ type: "text", text: JSON.stringify({ findings: maskRows(rows) }, null, 2) }],
        };
      });
    }

    if (name === "sniffr_posture") {
      return withDb(dbPath, (db) => {
        const id = latestScanId(db);
        if (!id) {
          return { content: [{ type: "text", text: JSON.stringify({ error: "no scans" }) }] };
        }
        const report = buildReport(db, id, { dbPath });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({ posture: report.posture, categories: report.categories }, null, 2),
            },
          ],
        };
      });
    }

    if (name === "sniffr_ignore_add") {
      if (!allowWrite) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({ error: "write disabled; restart with sniffr mcp --allow-write" }),
            },
          ],
          isError: true,
        };
      }
      const fp = String(args.fingerprint || "");
      const reason = String(args.reason || "mcp");
      return withDb(dbPath, (db) => {
        db.prepare("INSERT OR REPLACE INTO ignores(fingerprint,reason,added_at) VALUES(?,?,?)").run(
          fp,
          reason,
          new Date().toISOString()
        );
        db.prepare("UPDATE findings SET status='ignored' WHERE fingerprint=?").run(fp);
        return { content: [{ type: "text", text: JSON.stringify({ added: fp }) }] };
      });
    }

    return {
      content: [{ type: "text", text: JSON.stringify({ error: `unknown tool ${name}` }) }],
      isError: true,
    };
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}
