import fs from 'node:fs';
import YAML from 'yaml';
import { z } from 'zod';

export const PolicySchema = z.object({
  proxy: z.object({
    port: z.number().default(8899),
    allowlist: z.array(z.string()),
  }),
  secrets: z.array(
    z.object({
      dummy: z.string(),
      targetHost: z.string(),
      keyringService: z.string(),
      keyringAccount: z.string(),
    })
  ),
  honeyTokens: z.array(z.string()).default([]),
  firewall: z.object({
    blockedCommands: z.array(z.string()),
    blockedPaths: z.array(z.string()),
  }),
});

export type AgentGuardPolicy = z.infer<typeof PolicySchema>;

export function loadPolicy(filePath = 'agentguard.yaml'): AgentGuardPolicy {
  const raw = fs.readFileSync(filePath, 'utf-8');
  return PolicySchema.parse(YAML.parse(raw));
}
