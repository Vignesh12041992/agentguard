import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { z } from 'zod';

const host = z
  .string()
  .min(1)
  .transform((value) => normalizeHost(value));

const exactHost = z
  .string()
  .min(1)
  .transform((value) => normalizeHost(value))
  .refine((value) => !value.includes('*'), 'wildcards are not allowed for secret targetHost');

const SecretSchema = z
  .object({
    dummy: z.string().min(8).regex(/^[A-Za-z0-9_-]+$/, 'use letters, digits, _ or - only'),
    targetHost: exactHost,
    targetPort: z.number().int().default(443),
    /** API paths allowed to receive the dummy or real secret. Default all paths. */
    targetPaths: z.array(z.string().startsWith('/')).min(1).default(['/**']),
    source: z.enum(['keyring', 'env']).default('keyring'),
    keyringService: z.string().default('agentguard'),
    keyringAccount: z.string().optional(),
    envVar: z.string().optional(),
    agentEnv: z.array(z.string()).default([]),
    /** Make `git` present the dummy for this host (only under `agentguard run`/`env`). */
    gitCredential: z.boolean().default(false),
  })
  .refine((s) => (s.source === 'keyring' ? !!s.keyringAccount : !!s.envVar), {
    message: 'keyring secrets need keyringAccount; env secrets need envVar',
  });

const method = z.string().min(1).transform((value) => value.toUpperCase());

const AccessSchema = z.object({
  host,
  allow: z.array(
    z.object({
      methods: z.array(method).min(1),
      paths: z.array(z.string().startsWith('/')).min(1).default(['/**']),
    }),
  ),
});

const regex = z.string().refine((value) => {
  try {
    new RegExp(value);
    return true;
  } catch {
    return false;
  }
}, 'invalid regular expression');

export const PolicySchema = z.object({
  proxy: z.object({
    host: z.string().default('127.0.0.1'),
    port: z.number().int().default(8899),
    allowlist: z.array(host),
    passthrough: z.array(host).default([]),
    /** Extra PEM CA files to trust for upstream servers, relative to the policy file. */
    upstreamCAs: z.array(z.string().min(1)).default([]),
    /** Methods for hosts without an `access` entry. Read-only unless changed. */
    defaultMethods: z.array(method).default(['GET', 'HEAD', 'OPTIONS']),
    maxUrlLength: z.number().int().positive().default(2048),
    /** Request body cap in bytes for every host unless overridden. 0 disables. */
    maxBodyBytes: z.number().int().nonnegative().default(10 * 1024 * 1024),
    /** Requests per minute per host. 0 disables. */
    maxRequestsPerMinute: z.number().int().nonnegative().default(0),
  }),
  access: z.array(AccessSchema).default([]),
  limits: z
    .array(
      z.object({
        host,
        maxBodyBytes: z.number().int().nonnegative().optional(),
        maxRequestsPerMinute: z.number().int().nonnegative().optional(),
      }),
    )
    .default([]),
  secrets: z.array(SecretSchema).default([]),
  honeyTokens: z.array(z.string().min(8)).default([]),
  firewall: z.object({
    blockedCommands: z.array(z.string().min(1)).default([]),
    blockedCommandPatterns: z.array(regex).default([]),
    blockedPaths: z.array(z.string().min(1)).default([]),
    protectedPaths: z.array(z.string().min(1)).default([]),
  }),
});

export type AgentGuardPolicy = z.infer<typeof PolicySchema>;
export type SecretRule = AgentGuardPolicy['secrets'][number];

/** Accepts "github.com" or "https://github.com/x" and returns "github.com". */
export function normalizeHost(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
}

export function hostMatches(hostname: string, patterns: string[]): boolean {
  const h = normalizeHost(hostname);
  return patterns.some((p) => (p.startsWith('*.') ? h.endsWith(p.slice(1)) : h === p));
}

// Compiled ESM runs from dist/; the standalone CJS bundle sets __filename and uses the exe's folder.
export const packageRoot =
  typeof __filename === 'string'
    ? path.dirname(process.execPath)
    : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// Replaced at standalone build time by the contents of agentguard.yaml.
declare const __DEFAULT_POLICY__: string | undefined;

/** Default policy text used by `init`; embedded in the standalone binary. */
export function defaultPolicyText(): string {
  if (typeof __DEFAULT_POLICY__ === 'string') return __DEFAULT_POLICY__;
  return fs.readFileSync(path.join(packageRoot, 'agentguard.yaml'), 'utf-8');
}

/**
 * Find the policy file. An explicit path or AGENTGUARD_POLICY always wins;
 * otherwise the first existing file in `searchDirs` is used.
 */
export function findPolicyFile(
  explicit?: string,
  searchDirs: string[] = [process.cwd(), path.join(os.homedir(), '.agentguard')],
): string {
  const chosen = explicit ?? process.env.AGENTGUARD_POLICY;
  if (chosen) return path.resolve(chosen);
  for (const dir of searchDirs) {
    const candidate = path.join(dir, 'agentguard.yaml');
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`No agentguard.yaml found in: ${searchDirs.join(', ')}`);
}

export function loadPolicy(filePath: string = findPolicyFile()): AgentGuardPolicy {
  const raw = fs.readFileSync(filePath, 'utf-8');
  const policy = PolicySchema.parse(YAML.parse(raw));
  policy.proxy.upstreamCAs = policy.proxy.upstreamCAs.map((ca) => path.resolve(path.dirname(filePath), ca));
  return policy;
}

export interface Paths {
  policyFile: string;
  certDir: string;
  stateDir: string;
}

export function resolvePaths(policyFile: string): Paths {
  const base = path.dirname(policyFile);
  return {
    policyFile,
    certDir: path.resolve(process.env.AGENTGUARD_CERT_DIR ?? path.join(base, 'certs')),
    stateDir: path.resolve(process.env.AGENTGUARD_STATE_DIR ?? path.join(base, '.agentguard')),
  };
}
