import fs from 'node:fs';
import path from 'node:path';
import * as mockttp from 'mockttp';
import { AgentGuardPolicy } from '../config/policy.js';
import { getSecret } from '../secrets/vault.js';

export async function startEgressProxy(policy: AgentGuardPolicy) {
  const certDir = path.resolve('certs');
  fs.mkdirSync(certDir, { recursive: true });

  const keyPath = path.join(certDir, 'ca.key');
  const certPath = path.join(certDir, 'ca.pem');

  if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
    const ca = await mockttp.generateCACertificate({
      commonName: 'AgentGuard Local Root CA',
    });
    fs.writeFileSync(keyPath, ca.key);
    fs.writeFileSync(certPath, ca.cert);
    console.log(`[Init] Generated Root CA at ${certPath}`);
  }

  const server = mockttp.getLocal({
    https: { keyPath, certPath },
  });

  // Intercept every request before it leaves your machine
  await server.forAnyRequest().thenPassThrough({
    beforeRequest: async (req) => {
      const host = req.headers.host?.split(':')[0] ?? '';

      // 1. Domain Allowlist Enforcement
      if (!policy.proxy.allowlist.includes(host)) {
        console.warn(`[BLOCKED EGRESS] Unauthorized host: ${host}`);
        return {
          response: {
            statusCode: 403,
            body: `AgentGuard: Egress to ${host} is blocked by policy.`,
          },
        };
      }

      const rawHeaders = JSON.stringify(req.headers);
      const bodyText = await req.body.getText();

      // 2. Honey-Token Tripwire
      for (const honey of policy.honeyTokens) {
        if (rawHeaders.includes(honey) || bodyText.includes(honey)) {
          console.error(`[CRITICAL ALERT] Honey token detected in request to ${host}! Terminating.`);
          process.exit(1); // Kill switch (extend to kill child agent PID)
        }
      }

      // 3. Blind Secret Injection (Swap dummy token -> Windows Credential Manager token)
      const updatedHeaders: Record<string, string | string[]> = { ...req.headers };
      for (const rule of policy.secrets) {
        if (rule.targetHost === host) {
          for (const [headerKey, headerVal] of Object.entries(updatedHeaders)) {
            if (typeof headerVal === 'string' && headerVal.includes(rule.dummy)) {
              const realSecret = getSecret(rule.keyringService, rule.keyringAccount);
              if (!realSecret) {
                throw new Error(`Missing secret in Windows Credential Manager: ${rule.keyringAccount}`);
              }
              updatedHeaders[headerKey] = headerVal.replace(rule.dummy, realSecret);
              console.log(`[INJECTED] Swapped ${rule.dummy} -> real credential for ${host}`);
            }
          }
        }
      }

      return { headers: updatedHeaders };
    },

    // 4. Response Scrubber (Ensure secrets never echo back into LLM context)
    beforeResponse: async (res) => {
      let text = await res.body.getText();
      for (const rule of policy.secrets) {
        const realSecret = getSecret(rule.keyringService, rule.keyringAccount);
        if (realSecret && text.includes(realSecret)) {
          text = text.replaceAll(realSecret, '[REDACTED_BY_AGENTGUARD]');
        }
      }
      return { body: text };
    },
  });

  await server.start(policy.proxy.port);
  console.log(`[AgentGuard] HTTPS Egress Proxy running on http://127.0.0.1:${policy.proxy.port}`);
  return server;
}
