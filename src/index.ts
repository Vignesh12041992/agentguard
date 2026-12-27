#!/usr/bin/env node
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { Writable } from 'node:stream';
import spawn from 'cross-spawn';
import { isLockedDown, unlock } from './config/lockdown.js';
import { defaultPolicyText, findPolicyFile, loadPolicy, resolvePaths, AgentGuardPolicy, Paths } from './config/policy.js';

const USAGE = `agentguard-proxy <command> [--policy <file>]

  init                    Create agentguard.yaml (if missing) and the local root CA
  start                   Run the egress proxy
  run -- <cmd> [args]     Run an agent/tool with proxy, CA and dummy tokens set
  env [bash|powershell]   Print those variables for your shell
  secret set <ACCOUNT>    Store a real secret in the OS keychain (prompts)
  secret delete <ACCOUNT>
  mcp -- <cmd> [args]     Wrap a stdio MCP server
  check [METHOD] <URL>    Validate the policy or dry-run one request
  status                  Show policy, stored secrets and lockdown state
  unlock                  Clear a honey-token lockdown`;

/** The proxy/CA/dummy-token variables an agent process needs. */
export function agentEnv(policy: AgentGuardPolicy, paths: Paths): Record<string, string> {
  const proxy = process.env.AGENTGUARD_PROXY_URL ?? `http://127.0.0.1:${policy.proxy.port}`;
  const cert = path.join(paths.certDir, 'ca.pem');
  const bundle = path.join(paths.certDir, 'bundle.pem');
  const env: Record<string, string> = {
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    NO_PROXY: 'localhost,127.0.0.1,::1',
    // curl, git and others prefer the lowercase names, so an existing one would win.
    http_proxy: proxy,
    https_proxy: proxy,
    no_proxy: 'localhost,127.0.0.1,::1',
    NODE_EXTRA_CA_CERTS: cert,
    NODE_USE_ENV_PROXY: '1',
    SSL_CERT_FILE: bundle,
    REQUESTS_CA_BUNDLE: bundle,
    CURL_CA_BUNDLE: bundle,
    GIT_SSL_CAINFO: bundle,
  };
  for (const rule of policy.secrets) for (const name of rule.agentEnv) env[name] = rule.dummy;
  Object.assign(env, gitEnv(policy));
  return env;
}

/** Per-process git config via env vars, so your real ~/.gitconfig is never edited. */
function gitEnv(policy: AgentGuardPolicy): Record<string, string> {
  const config: [string, string][] = [];
  // Git for Windows defaults to schannel, which ignores GIT_SSL_CAINFO.
  if (process.platform === 'win32') config.push(['http.sslBackend', 'openssl']);
  for (const rule of policy.secrets.filter((r) => r.gitCredential)) {
    const origin = `https://${rule.targetHost}${rule.targetPort === 443 ? '' : `:${rule.targetPort}`}`;
    // The empty value drops your real credential helpers for this host.
    config.push([`credential.${origin}.helper`, '']);
    config.push([
      `credential.${origin}.helper`,
      `!f() { test "$1" = get && echo username=x-access-token && echo 'password=${rule.dummy}'; }; f`,
    ]);
  }
  const env: Record<string, string> = { GIT_CONFIG_COUNT: String(config.length) };
  config.forEach(([key, value], i) => {
    env[`GIT_CONFIG_KEY_${i}`] = key;
    env[`GIT_CONFIG_VALUE_${i}`] = value;
  });
  return env;
}

function portOpen(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host: '127.0.0.1' });
    socket.once('connect', () => (socket.destroy(), resolve(true)));
    socket.once('error', () => resolve(false));
  });
}

async function readHidden(prompt: string): Promise<string> {
  if (!process.stdin.isTTY) return fs.readFileSync(0, 'utf-8').trim();
  process.stdout.write(prompt);
  const muted = new Writable({ write: (_c, _e, done) => done() });
  const rl = readline.createInterface({ input: process.stdin, output: muted, terminal: true });
  const value = await new Promise<string>((resolve) => rl.question('', resolve));
  rl.close();
  process.stdout.write('\n');
  return value.trim();
}

export async function main(argv = process.argv.slice(2)): Promise<void> {
  const split = argv.indexOf('--');
  const own = split === -1 ? argv : argv.slice(0, split);
  const rest = split === -1 ? [] : argv.slice(split + 1);

  const flag = own.indexOf('--policy');
  const explicit = flag === -1 ? undefined : own.splice(flag, 2)[1];
  const [command, ...args] = own;

  if (!command || command === 'help' || command === '--help') return console.log(USAGE);

  if (command === 'init') {
    const target = path.resolve(explicit ?? 'agentguard.yaml');
    if (!fs.existsSync(target)) {
      fs.writeFileSync(target, defaultPolicyText());
      console.log(`Created ${target}`);
    }
    const { ensureCertificates } = await import('./proxy/egress-proxy.js');
    const certs = await ensureCertificates(resolvePaths(target).certDir);
    return console.log(`Root CA: ${certs.certPath}`);
  }

  const policyFile = findPolicyFile(explicit);
  const policy = loadPolicy(policyFile);
  const paths = resolvePaths(policyFile);

  switch (command) {
    case 'start': {
      const { startEgressProxy } = await import('./proxy/egress-proxy.js');
      const server = await startEgressProxy(policy, paths);
      if (process.env.AGENTGUARD_PUBLIC_DIR) {
        // Share only the public certificates (never ca.key) with agent containers.
        fs.mkdirSync(process.env.AGENTGUARD_PUBLIC_DIR, { recursive: true });
        for (const file of ['ca.pem', 'bundle.pem']) {
          fs.copyFileSync(path.join(paths.certDir, file), path.join(process.env.AGENTGUARD_PUBLIC_DIR, file));
        }
      }
      if (isLockedDown(paths.stateDir)) console.warn('[AgentGuard] LOCKED DOWN. Run "agentguard-proxy unlock".');
      for (const signal of ['SIGINT', 'SIGTERM'] as const) {
        process.on(signal, () => void server.stop().finally(() => process.exit(0)));
      }
      return;
    }
    case 'run': {
      if (!rest.length) throw new Error('Usage: agentguard-proxy run -- <command> [args]');
      if (!(await portOpen(policy.proxy.port))) {
        throw new Error(`Proxy is not running on port ${policy.proxy.port}. Run "agentguard-proxy start" first.`);
      }
      const env: NodeJS.ProcessEnv = { ...process.env };
      // A real token already in your shell must not leak into the agent.
      for (const rule of policy.secrets) if (rule.keyringAccount) delete env[rule.keyringAccount];
      // Do not hand real secrets from this shell to the agent.
      for (const rule of policy.secrets) if (rule.envVar) delete env[rule.envVar];
      const child = spawn(rest[0], rest.slice(1), {
        stdio: 'inherit',
        env: { ...env, ...agentEnv(policy, paths), AGENTGUARD_POLICY: policyFile },
      });
      child.on('error', (err) => {
        console.error(`Cannot run ${rest[0]}: ${err.message}`);
        process.exit(1);
      });
      child.on('close', (code) => process.exit(code ?? 1));
      return;
    }
    case 'env': {
      const powershell = (args[0] ?? (process.platform === 'win32' ? 'powershell' : 'bash')) === 'powershell';
      for (const [k, v] of Object.entries(agentEnv(policy, paths))) {
        const quoted = v.replaceAll("'", powershell ? "''" : "'\\''");
        console.log(powershell ? `$env:${k} = '${quoted}'` : `export ${k}='${quoted}'`);
      }
      return;
    }
    case 'secret': {
      const [action, account] = args;
      const rule = policy.secrets.find((s) => s.source === 'keyring' && s.keyringAccount === account);
      if (!['set', 'delete'].includes(action ?? '') || !rule) {
        const known = [...new Set(policy.secrets.map((s) => s.keyringAccount).filter(Boolean))];
        throw new Error(`Usage: agentguard-proxy secret set|delete <ACCOUNT>. Accounts in policy: ${known.join(', ')}`);
      }
      const vault = await import('./secrets/vault.js');
      if (action === 'delete') {
        vault.deleteSecret(rule.keyringService, account);
        return console.log(`Deleted ${account}`);
      }
      const value = await readHidden(`Value for ${account} (input hidden): `);
      if (!value) throw new Error('Empty value, nothing stored.');
      vault.setSecret(rule.keyringService, account, value);
      return console.log(`Stored ${account} in the OS keychain.`);
    }
    case 'mcp': {
      if (!rest.length) throw new Error('Usage: agentguard-proxy mcp -- <command> [args]');
      const { startMcpProxy } = await import('./firewall/mcp-proxy.js');
      return startMcpProxy(policy, paths.stateDir, rest[0], rest.slice(1));
    }
    case 'check': {
      const { checkRequest, summarizePolicy } = await import('./config/check.js');
      if (args.length === 0) {
        const summary = summarizePolicy(policy, paths);
        console.log(`Policy OK: ${summary.policyFile}`);
        console.log(`Allowlist: ${summary.allowlist} host(s), passthrough: ${summary.passthrough} host(s)`);
        console.log(`Access rules: ${summary.accessHosts} host(s); limit overrides: ${summary.limitHosts}`);
        console.log(
          `Default limits: ${summary.defaultBodyLimit === 0 ? 'no body cap' : `${summary.defaultBodyLimit} bytes/request`}, ` +
            `rate: ${summary.defaultRateLimit === 0 ? 'off' : `${summary.defaultRateLimit}/minute`}`,
        );
        console.log(`Secrets: ${summary.secrets.total} configured, ${summary.secrets.available} available`);
        console.log(`Lockdown: ${summary.lockedDown ? 'YES' : 'no'}`);
        return;
      }
      if (args.length > 2) throw new Error('Usage: agentguard-proxy check [METHOD] <URL>');
      const method = args.length === 2 ? args[0] : 'GET';
      const url = args.length === 2 ? args[1] : args[0];
      const result = checkRequest(policy, paths, method, url);
      console.log(`Request: ${result.method} ${result.url}`);
      console.log(`Host:    ${result.host}`);
      if (result.allowed) {
        console.log(
          `Access:  ALLOWED${result.passthrough ? ' (passthrough: tunnelled without inspection)' : ''}`,
        );
      } else {
        console.log(`Access:  BLOCKED - ${result.reason}`);
        process.exitCode = 1;
      }
      const limits = result.requestLimit;
      console.log(
        `Limits:  ${limits.maxBodyBytes === 0 ? 'no body cap' : `${limits.maxBodyBytes} bytes/request`}, ` +
          `rate: ${limits.maxRequestsPerMinute === 0 ? 'off' : `${limits.maxRequestsPerMinute}/minute`}`,
      );
      if (result.secret) {
        const status = !result.secret.pathAllowed
          ? 'not allowed on this path'
          : result.secret.available
            ? 'available'
            : 'MISSING';
        console.log(`Secret:  ${result.secret.name} (${status})`);
      }
      return;
    }
    case 'status': {
      const { resolveSecret } = await import('./secrets/vault.js');
      console.log(`Policy:   ${policyFile}`);
      console.log(`Proxy:    port ${policy.proxy.port} (${(await portOpen(policy.proxy.port)) ? 'running' : 'stopped'})`);
      console.log(`Lockdown: ${isLockedDown(paths.stateDir) ? 'YES' : 'no'}`);
      console.log(`Audit:    ${path.join(paths.stateDir, 'audit.jsonl')}`);
      for (const rule of policy.secrets) {
        const name = rule.keyringAccount ?? rule.envVar;
        console.log(`Secret:   ${name} -> ${rule.targetHost}: ${resolveSecret(rule) ? 'available' : 'MISSING'}`);
      }
      return;
    }
    case 'unlock':
      // Agents run commands without a terminal. This holds even if the hook misses one.
      if (!process.stdin.isTTY) throw new Error('unlock must be run by a person in an interactive terminal.');
      unlock(paths.stateDir);
      return console.log('Lockdown cleared.');
    default:
      throw new Error(`Unknown command "${command}"\n\n${USAGE}`);
  }
}
