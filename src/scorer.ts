import type { Finding, Severity } from "./types.js";
import { SEVERITY_WEIGHT } from "./types.js";

export interface ScoreResult {
  score: number;
  counts: Record<Severity, number>;
  perCategory: { category: string; score: number; count: number }[];
}

/**
 * Posture score: start at 100, subtract severity-weighted penalty.
 * Verified-live findings weigh 1.5x. Sqrt diminishing returns.
 */
export function score(findings: Finding[]): ScoreResult {
  const counts: Record<Severity, number> = {
    critical: 0, high: 0, medium: 0, low: 0, info: 0,
  };
  const byCat: Record<string, { penalty: number; count: number }> = {};

  let raw = 0;
  for (const f of findings) {
    if (f.meta?.status === "ignored") continue;
    counts[f.severity]++;
    let w = SEVERITY_WEIGHT[f.severity];
    if (f.verification?.state === "verified") w *= 1.5;
    raw += w;
    byCat[f.category] ??= { penalty: 0, count: 0 };
    byCat[f.category].penalty += w;
    byCat[f.category].count++;
  }

  const penalty = Math.min(100, Math.round(8 * Math.sqrt(raw)));
  const overall = Math.max(0, 100 - penalty);

  const perCategory = Object.entries(byCat).map(([category, v]) => ({
    category,
    score: Math.max(0, 100 - Math.min(100, Math.round(10 * Math.sqrt(v.penalty)))),
    count: v.count,
  }));

  return { score: overall, counts, perCategory };
}

export function grade(s: number): string {
  if (s >= 90) return "Strong";
  if (s >= 75) return "Good";
  if (s >= 50) return "Weak";
  if (s >= 30) return "Poor";
  return "Critical";
}
