# AgentGuard

A lightweight, zero-trust egress and policy proxy for AI coding agents (Claude Code, Devin, custom agents), written in TypeScript.

Your agent gets a **dummy** token. AgentGuard swaps in the real one on the way out, only for the host it belongs to, and removes it from the response on the way back.

> **Status: v0.2, early.** It reduces accidents and raises the cost of misuse. It is not a sandbox. Read [Security model](#security-model) before relying on it.

## How it works

```
Claude Code / Devin / custom agent
   |  dummy keys + HTTPS_PROXY            |  tool calls          |  MCP (stdio)
   v                                      v                      v
 Egress proxy                          PreToolUse hook        MCP wrapper
   1. honey-token tripwire                blocks commands        blocks tool calls
   2. host allowlist                      and file paths         and scrubs replies
   3. secret injection + scrubbing
   |  real token, HTTPS only
   v
GitHub API / internal services
```

All three read the same `agentguard.yaml` and share one lockdown state.

| Layer | What it does | Works with |
| --- | --- | --- |
| Egress proxy | Allowlist, secret injection, response scrubbing, honey tokens | Anything that honours `HTTPS_PROXY` and can trust a custom CA |
| Claude Code hook | Blocks destructive commands, sensitive paths, edits to the guard itself | Claude Code |
| MCP wrapper | Same path, command and honey checks on `tools/call`; scrubs replies | Any stdio MCP client |
| Docker mode | Removes every other route to the internet | Any containerised agent |

## Requirements

- Node.js 22.15 or newer (not needed for standalone binaries)
- Windows, macOS or Linux. Secrets go in Windows Credential Manager, macOS Keychain or Linux Secret Service. On headless Linux or in containers, use `source: env`.
- Docker (optional, for enforced isolation)

## Quick start from source

```bash
git clone https://github.com/Vignesh12041992/agentguard
cd agentguard
npm install                                        # also builds dist/
node bin/agentguard-proxy.mjs init                       # creates the local root CA
node bin/agentguard-proxy.mjs secret set GITHUB_TOKEN    # hidden prompt
node bin/agentguard-proxy.mjs start                      # leave running
```

In a second terminal:

```bash
node bin/agentguard-proxy.mjs run -- claude
```

`run` sets the proxy, CA and dummy-token variables for that process only. `npm link` lets you type `agentguard-proxy` instead of `node bin/agentguard-proxy.mjs`.

Full walkthrough with expected output: [docs/TESTING.md](docs/TESTING.md).

## Quick start with npx (after the first release)

> **Not available yet.** Use the source install above until the package is published to npm (see [Releasing](#releasing)). It is named `agentguard-proxy` because npm already has an `agent-guard` package and rejects look-alike names.

In your project folder:

```bash
npx agentguard-proxy init                       # agentguard.yaml + local CA
npx agentguard-proxy secret set GITHUB_TOKEN
npx agentguard-proxy start                      # leave running
npx agentguard-proxy run -- claude              # second terminal
```

`init` git-ignores the generated `certs/` folder. For the Claude Code hook, install globally (`npm i -g agentguard-proxy`) so its path stays stable, then point the hook at `<npm root -g>/agentguard-proxy/bin/agentguard-hook.mjs` as shown under [Claude Code hook](#claude-code-hook).

## Standalone binaries (no Node.js needed)

**There is no release yet.** Each GitHub release will include standalone executables built by [binaries.yml](.github/workflows/binaries.yml) for:

- Windows: `win32-x64`, `win32-arm64`
- macOS: `darwin-x64`, `darwin-arm64`
- Linux: `linux-x64`, `linux-arm64`

Each archive/binary is named `agentguard-proxy-<os>-<arch>[.exe]` and `agentguard-hook-<os>-<arch>[.exe]`. Download both, then run them directly, for example on Windows:

```powershell
.\agentguard-proxy-win32-x64.exe init
.\agentguard-proxy-win32-x64.exe secret set GITHUB_TOKEN
.\agentguard-proxy-win32-x64.exe start
```

In a second terminal:

```powershell
.\agentguard-proxy-win32-x64.exe run -- claude
```

For the Claude Code hook, use the full path to `agentguard-hook-win32-x64.exe` (see [Claude Code hook](#claude-code-hook)). You can rename the files, for example to `agentguard-proxy.exe` and `agentguard-hook.exe`.

Build the binaries yourself with `npm run build:bin` (output in `dist-bin/`). CI also builds downloadable artifacts on pushes to `main`, on pull requests that touch the build, and when you start the workflow manually from the Actions tab.

## Commands

| Command | Purpose |
| --- | --- |
| `init` | Create `agentguard.yaml` (if missing) and the root CA |
| `start` | Run the egress proxy |
| `run -- <cmd>` | Run an agent or tool behind the proxy |
| `env [bash\|powershell]` | Print the variables to set in your own shell |
| `secret set\|delete <ACCOUNT>` | Manage keychain secrets |
| `mcp -- <cmd>` | Wrap a stdio MCP server |
| `check [METHOD] <URL>` | Validate the policy, or dry-run one request against it |
| `status` | Policy file, proxy, lockdown and secret availability |
| `unlock` | Clear a honey-token lockdown (interactive terminal only) |

Every command accepts `--policy <file>`. Without it: `AGENTGUARD_POLICY`, then `./agentguard.yaml`, then `~/.agentguard/agentguard.yaml`.

## Configuration

`agentguard.yaml` is commented inline.

| Key | Meaning |
| --- | --- |
| `proxy.host`, `proxy.port` | Listen address. Default `127.0.0.1:8899` |
| `proxy.allowlist` | Reachable hosts. `*.example.com` matches subdomains |
| `proxy.upstreamCAs` | PEM files of private CAs to trust for upstream servers. Applies to all upstream hosts |
| `proxy.defaultMethods` | Methods for hosts with no `access` entry. Default `GET, HEAD, OPTIONS` |
| `proxy.maxUrlLength` | Longest URL accepted. Default 2048 |
| `proxy.maxBodyBytes` | Request body cap in bytes for all hosts. `0` disables. Default 10 MiB |
| `proxy.maxRequestsPerMinute` | Requests per minute per host. `0` disables. Default off |
| `access[]` | Per-host `methods` and `paths` the agent may use. Replaces the default for that host |
| `limits[]` | Per-host `maxBodyBytes` / `maxRequestsPerMinute` overrides. First matching entry wins |
| `proxy.passthrough` | Reachable but **not inspected** (model API) |
| `secrets[]` | `dummy`, `targetHost` (exact host, no wildcards), `targetPort` (443), `targetPaths` (`["/**"]`), `source` (`keyring`/`env`), `keyringService`, `keyringAccount`, `envVar`, `agentEnv`, `gitCredential` |
| `honeyTokens[]` | Fake credentials that trigger lockdown |
| `firewall.blockedCommands` | Forbidden substrings |
| `firewall.blockedCommandPatterns` | Forbidden regular expressions |
| `firewall.blockedPaths` | No read or write |
| `firewall.protectedPaths` | Read-only to the agent |

Environment overrides: `AGENTGUARD_POLICY`, `AGENTGUARD_HOST`, `AGENTGUARD_CERT_DIR`, `AGENTGUARD_STATE_DIR`, `AGENTGUARD_PUBLIC_DIR`, `AGENTGUARD_PROXY_URL`. An `envVar` secret can also come from `<envVar>_FILE` (Docker or Kubernetes secrets).

## Method and path rules

The agent can read by default and cannot write. `git clone` and `fetch` work; `git push` is refused until you allow it:

```yaml
access:
  - host: "github.com"
    allow:
      - methods: [GET, HEAD]
      - methods: [POST]
        paths:
          - "/*/*/git-upload-pack"              # clone and fetch
          - "/YOUR_NAME/YOUR_REPO.git/git-receive-pack"   # push to one repository
```

A blocked request is answered with `403`, naming the method and path, and logged as `[BLOCKED REQUEST]`.

This narrows leaks but does not end them: data can still travel in the URL or headers of an allowed request (URL length is capped), and passthrough hosts are not checked.

## API endpoint pinning

A rogue agent can change its own base URL or SDK endpoint. Three checks stop that from leaking a real credential:

- **Host allowlist.** The proxy only connects to hosts on `proxy.allowlist` (plus `proxy.passthrough`), and the `Host` header must match the TLS destination. Pointing the base URL at another host is refused before any secret is injected. Avoid wildcard hosts where you can.
- **Exact secret host.** `secrets[].targetHost` must be an exact host (wildcards are rejected by the schema). The real secret is only injected for HTTPS requests to that host and `targetPort`.
- **Pinned API paths.** `secrets[].targetPaths` lists the paths allowed to receive the dummy or the real secret:

```yaml
secrets:
  - dummy: "ag_dummy_github_token"
    targetHost: "api.github.com"
    targetPaths: ["/user", "/repos/**", "/graphql"]
    source: keyring
    keyringAccount: "GITHUB_TOKEN"
    agentEnv: ["GITHUB_TOKEN", "GH_TOKEN"]
```

Sending a dummy credential to any other host, port, protocol or path is refused with `403` and logged as `[BLOCKED REQUEST]`; the real secret is never injected there. `targetPaths` defaults to `["/**"]` for compatibility, so set narrow paths for each secret.

Use `access[].paths` the same way to pin endpoints for requests that do not carry a secret. `check` shows `(not allowed on this path)` when a request is on a pinned secret's host but outside its `targetPaths`. Passthrough hosts are still not inspected.

## Request limits

Bodies are capped at 10 MiB by default, and the rate limit is off by default. Set defaults or per-host overrides under `limits`:

```yaml
proxy:
  maxBodyBytes: 10485760
  maxRequestsPerMinute: 0
limits:
  - host: "api.github.com"
    maxBodyBytes: 1048576
    maxRequestsPerMinute: 30
  - host: "*.internal.example"
    maxRequestsPerMinute: 120
```

The first matching `limits` entry replaces both defaults for that host. Oversized requests get `413`, excess requests get `429` with `Retry-After: 60`. Counters are in memory per proxy process and reset on restart. Limits apply to inspected hosts only; passthrough hosts are not checked.

## Check a request

Validate the policy and see whether a request would be allowed without starting the proxy:

```bash
node bin/agentguard-proxy.mjs check
node bin/agentguard-proxy.mjs check POST https://api.github.com/repos/me/app/pulls
```

The one-argument form defaults to `GET`. Output shows the host, ALLOWED or BLOCKED with the reason, the effective limits for that host, and whether a matching secret exists and is available (or `not allowed on this path`). It never prints secret values. Exit code is `0` if the policy is valid / the request is allowed, `1` otherwise.

## Audit log

Every policy decision is appended to `<state dir>/audit.jsonl` (default `<policy dir>/.agentguard/audit.jsonl`) as one JSON object per line. Events come from all three layers (`proxy`, `hook`, `mcp`): `request.allowed`, `request.blocked`, `secret.injected`, `response.scrubbed`, `tool.allowed`, `tool.blocked`, `honey.detected` and `lockdown`.

Fields are `time`, `layer`, `action`, `outcome`, `host`, `method`, `path` (no query string), `tool`, `status`, `reason` and the secret rule name (account or env var). Request headers, bodies and real secret values are never logged, and the state directory is git-ignored. Passthrough hosts are not logged because they are not inspected.

## Claude Code hook

`.claude/settings.json` in this repo runs `bin/agentguard-hook.mjs` before every tool call. It fails closed: if it cannot load or parse its policy, the call is blocked.

- **Run `npm install` before opening Claude Code here**, otherwise every tool call is blocked.
- While the hook is active, Claude cannot edit `agentguard.yaml` or `.claude/settings.json`. Edit those yourself.

**Use it in another project:** add this to that project's `.claude/settings.json` (or `~/.claude/settings.json` for all projects), with the path to your clone:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "node",
            "args": ["/absolute/path/to/agentguard/bin/agentguard-hook.mjs"],
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

The hook uses that project's `agentguard.yaml` if it has one, otherwise the one in the AgentGuard folder. `onFailure` needs Claude Code 2.1.295 or newer.

## MCP wrapper

Put AgentGuard in front of a stdio server in your MCP config:

```json
{
  "mcpServers": {
    "files": {
      "command": "node",
      "args": [
        "/path/to/agentguard/bin/agentguard-proxy.mjs", "mcp",
        "--policy", "/path/to/agentguard.yaml",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

Remote (HTTP) MCP servers are not wrapped. Route them through the egress proxy and allowlist their hosts.

## Docker (enforced mode)

```bash
export AGENTGUARD_SECRET_GITHUB_TOKEN=...   # PowerShell: $env:AGENTGUARD_SECRET_GITHUB_TOKEN = '...'
docker compose up -d --build
docker compose exec agent curl https://api.github.com/user -H "Authorization: Bearer ag_dummy_github_token"
```

The agent container is on an internal network, so AgentGuard is its only way out. Replace the sample `agent` service with your own image; it needs to trust `/ca/bundle.pem`. The policy is [docker/agentguard.yaml](docker/agentguard.yaml). The agent container never sees `ca.key` or the real token.

Unlock: `docker compose exec agentguard node bin/agentguard-proxy.mjs unlock --policy /config/agentguard.yaml`

## OpenBao demo

[examples/openbao](examples/openbao/README.md) runs OpenBao, AgentGuard and a sample agent together: the agent reads a secret while holding only a dummy token.

## Security model

**What it helps with:** an agent that runs a destructive command by mistake, reads a credential file, pastes a planted secret into a request, or calls an unexpected host.

**What it does not do:**

- **Local mode is cooperative.** A process can unset `HTTPS_PROXY` and connect directly. An agent running as your user can also read your keychain with its own code. Use Docker mode when that matters.
- **The hook matches patterns.** A script file, string concatenation or encoding can get past it, and so can changing directory before touching a protected file. A search over a whole folder can still surface lines from a `.env` file.
- **Allowed hosts can receive data.** Keep write rules narrow and use a fine-grained token with the minimum scope. Read requests can still smuggle small amounts of data in URLs and headers.
- **Default `targetPaths` is `/**`.** Pin each secret to the API paths it needs so a changed endpoint on the same host cannot receive the real token.
- **Passthrough hosts are not inspected**, including by the honey-token check and lockdown.
- **Honey tokens are matched literally** (plus HTTP Basic decoding). Re-encoded values are not detected.
- **The audit log holds metadata.** It records hosts, paths, tool names and reasons, never secrets or query strings, but treat the file as sensitive. The proxy log streams to stdout; rotate or truncate `audit.jsonl` yourself.
- **Rate limits are in memory.** They reset when the proxy restarts and are per process, not shared across replicas. Passthrough hosts are not counted.
- **AWS is not supported yet.** SigV4 signs requests with the secret key, so swapping a header cannot work; it needs re-signing. STS and OpenBao/Vault secret providers are not implemented. OpenBao works as a protected destination (see the demo), not yet as a place AgentGuard reads secrets from.
- A corporate upstream proxy is not supported yet: AgentGuard connects to the internet directly.
- WebSockets are rejected. MCP over SSE/HTTP is not wrapped. Responses from secret hosts are buffered in memory.

**Your CA key** (`certs/ca.key`) can impersonate any site to anything that trusts it. It is git-ignored. Do not commit or share it, and avoid adding the CA to your system trust store unless a tool requires it.

## Project layout

```
agentguard/
  certs/                  local root CA (generated, git-ignored)
  src/
    config/policy.ts      Zod schema and YAML loader
    config/check.ts       dry-run policy checks for `check`
    config/lockdown.ts    shared lockdown state
    audit/log.ts          JSONL audit log writer
    secrets/vault.ts      keychain and env secret providers
    proxy/egress-proxy.ts HTTPS MITM proxy and secret injector
    proxy/limits.ts       per-host body and rate limits
    proxy/access.ts       method and path rules
    firewall/rules.ts     checks shared by hook and MCP wrapper
    firewall/mcp-proxy.ts stdio MCP wrapper
    firewall/hook-guard.ts Claude Code PreToolUse hook
    index.ts              CLI entrypoint
  bin/                    launchers
  docker/                 container policy
  examples/openbao/       end-to-end demo
  test/                   unit and end-to-end tests
  agentguard.yaml         policy and secret mapping
```

## Development

```bash
npm test         # build + all tests (needs curl and git on PATH)
npm run dev      # run the proxy from source
npm run build:bin  # build standalone binaries into dist-bin/
npm run smoke:bin  # check the binaries built for this OS/arch
```

Rebuild with `npm run build` after editing `src/`, because the launchers run `dist/`.

## Releasing

The first publish is manual, from your machine:

```bash
npm login
npm publish --access public
```

Publish to npm before creating the GitHub release for the same version; `release.yml` then skips it.

Then, on npmjs.com, open the package settings and add this GitHub repository with workflow `release.yml` as a **trusted publisher**. After that, publishing a GitHub release runs [release.yml](.github/workflows/release.yml), with no stored token. The same release triggers [binaries.yml](.github/workflows/binaries.yml), which attaches the standalone executables to the release. Bump `version` in `package.json` first.

## License

[Apache 2.0](LICENSE)

## Roadmap

AWS SigV4 re-signing, STS and OpenBao secret providers, remote MCP wrapping, an approval queue.
