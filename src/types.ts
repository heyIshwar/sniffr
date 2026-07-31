export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type VerificationState = "verified" | "revoked" | "unverified" | "error";

export interface FileEntry {
  abs: string;
  rel: string;
  root: string;
  size: number;
  mode: number;
}

export interface ScopeInfo {
  profile: string;
  roots: string[];
  excludes: string[];
}

export interface Finding {
  probeId: string;
  category: string;
  severity: Severity;
  title: string;
  resource: string;
  line?: number;
  evidenceMasked: string;
  remediation: string;
  /** stable identity for de-dup across scans */
  fingerprint: string;
  confidence?: number;
  verification?: { state: VerificationState; checkedAt?: string };
  meta?: Record<string, string | number | boolean>;
}

export interface ProbeContext {
  root: string;
  roots: string[];
  home: string;
  files: FileEntry[];
  /** allowlisted value regexes (compiled) */
  isAllowlisted: (value: string) => boolean;
  /** baseline ignore fingerprints loaded from db */
  ignored: Set<string>;
  /** emit progress to the user */
  log: (msg: string) => void;
}

export interface Probe {
  id: string;
  category: string;
  platforms: string[]; // "darwin" | "linux" | "*"
  description: string;
  run(ctx: ProbeContext): Promise<Finding[]>;
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 2,
  info: 0,
};

export const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};
