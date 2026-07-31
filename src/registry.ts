import type { Probe } from "./types.js";
import { secretsProbe } from "./probes/secrets.js";
import { permsProbe } from "./probes/perms.js";
import { gitExposeProbe } from "./probes/gitExpose.js";
import { macosPostureProbe } from "./probes/macosPosture.js";
import { agentConfigsProbe } from "./probes/agentConfigs.js";

export const ALL_PROBES: Probe[] = [
  secretsProbe,
  permsProbe,
  gitExposeProbe,
  agentConfigsProbe,
  macosPostureProbe,
];

export function probesFor(names: string[] | "*"): Probe[] {
  const plat = process.platform;
  const supported = ALL_PROBES.filter(
    (p) => p.platforms.includes("*") || p.platforms.includes(plat)
  );
  if (names === "*") return supported;
  return supported.filter((p) => names.includes(p.id));
}
