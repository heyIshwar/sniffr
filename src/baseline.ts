import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface BaselineFile {
  $schema: "sniffr/baseline/v1";
  generatedAt: string;
  fingerprints: { fingerprint: string; reason?: string }[];
}

export function baselinePath(root: string): string {
  return join(root, ".sniffr-baseline.json");
}

export function loadBaseline(root: string): Set<string> {
  const p = baselinePath(root);
  if (!existsSync(p)) return new Set();
  try {
    const raw = JSON.parse(readFileSync(p, "utf8")) as BaselineFile;
    return new Set((raw.fingerprints || []).map((f) => f.fingerprint));
  } catch {
    return new Set();
  }
}

export function writeBaseline(
  root: string,
  fingerprints: { fingerprint: string; reason?: string }[]
): string {
  const body: BaselineFile = {
    $schema: "sniffr/baseline/v1",
    generatedAt: new Date().toISOString(),
    fingerprints,
  };
  const p = baselinePath(root);
  writeFileSync(p, JSON.stringify(body, null, 2) + "\n");
  return p;
}
