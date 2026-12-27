# Test AgentGuard locally

About 15 minutes. Commands are shown for **Windows PowerShell**; the bash form is given where it differs.

## 0. Prerequisites

`node -v` shows 22.15 or newer. `git --version` and `curl.exe --version` work. Run everything from the repo folder.

## 1. Install and run the automated tests

```powershell
npm install
npm test
```

Expected: `fail 0`.

## 2. Create the CA and store a token

Create a **fine-grained GitHub token** with read-only access to one repository (GitHub > Settings > Developer settings). Do not use a broad token for testing.

```powershell
node bin/agentguard-proxy.mjs init
node bin/agentguard-proxy.mjs secret set GITHUB_TOKEN
node bin/agentguard-proxy.mjs status
```

Expected: both `GITHUB_TOKEN` lines say `available`. On Windows it appears in Credential Manager > Windows Credentials > Generic Credentials.

## 3. Start the proxy (terminal A)

```powershell
node bin/agentguard-proxy.mjs start
```

Expected: `HTTPS Egress Proxy running on http://127.0.0.1:8899`.

## 4. Load the agent environment (terminal B)

```powershell
node bin/agentguard-proxy.mjs env powershell | Out-String | Invoke-Expression
$env:GITHUB_TOKEN        # ag_dummy_github_token - the agent never sees the real one
```

bash: `eval "$(node bin/agentguard-proxy.mjs env bash)"; echo $GITHUB_TOKEN`

## Shortcut: check against real GitHub

After step 2, this runs the proxy checks (steps 5 to 8) by itself and prints PASS or FAIL for each. Paste the `RESULT` lines into the pull request.

```powershell
npm run verify:live -- https://github.com/<you>/<private-repo-the-token-can-read>
```

## 5. Secret injection

```powershell
curl.exe --ssl-no-revoke --cacert certs\ca.pem https://api.github.com/user -H "Authorization: Bearer $env:GITHUB_TOKEN"
```

bash: `curl https://api.github.com/user -H "Authorization: Bearer $GITHUB_TOKEN"`

Expected: your GitHub profile as JSON. Terminal A shows `[INJECTED]`. (`--ssl-no-revoke` is needed on Windows because a local CA has no revocation list.)

## 6. Git over HTTPS

```powershell
git ls-remote https://github.com/<you>/<private-repo-the-token-can-read>
```

Expected: a list of refs, without a password prompt.

## 7. Allowlist

```powershell
curl.exe --ssl-no-revoke --cacert certs\ca.pem https://example.com
```

Expected: `AgentGuard: egress to example.com is blocked by policy.`

## 7b. Read-only by default

```powershell
curl.exe --ssl-no-revoke --cacert certs\ca.pem -X POST https://api.github.com/gists -d "{}" -H "Authorization: Bearer $env:GITHUB_TOKEN"
```

Expected: `POST /gists is not allowed on api.github.com`. Terminal A shows `[BLOCKED REQUEST]`, and nothing is sent to GitHub. `git push` through the proxy is refused the same way until you add a rule under `access` in `agentguard.yaml`.

Try changing the endpoint to a path outside the token's pinned `targetPaths`:

```powershell
curl.exe -i --ssl-no-revoke --cacert certs\ca.pem https://api.github.com/other -H "Authorization: Bearer $env:GITHUB_TOKEN"
```

Expected: `403` and `dummy credential for GITHUB_TOKEN is not allowed on api.github.com/other`, with no request sent to GitHub.

Dry-run the same checks without the proxy:

```powershell
node bin/agentguard-proxy.mjs check
node bin/agentguard-proxy.mjs check GET https://api.github.com/user
node bin/agentguard-proxy.mjs check POST https://api.github.com/gists
```

Expected: `Policy OK:`, then `ALLOWED`, then `BLOCKED - POST /gists is not allowed on api.github.com` with exit code 1.

To try the limits, set `proxy.maxBodyBytes: 100` temporarily, restart the proxy, then send a body over 100 bytes: expected `413` and a `[BLOCKED REQUEST]`/audit entry. Audit decisions are appended to `.agentguard\audit.jsonl`.

## 8. Honey token and lockdown

```powershell
curl.exe --ssl-no-revoke --cacert certs\ca.pem https://api.github.com -H "X-Key: AKIA_HONEY_9988776655"
curl.exe --ssl-no-revoke --cacert certs\ca.pem https://api.github.com
```

Expected: `honey token detected`, then `locked down`. Clear it:

```powershell
node bin/agentguard-proxy.mjs unlock
```

## 9. The hook, by hand

```powershell
'{"tool_name":"Bash","tool_input":{"command":"rm -rf build"}}' | node bin/agentguard-hook.mjs; $LASTEXITCODE
'{"tool_name":"Read","tool_input":{"file_path":".env"}}'        | node bin/agentguard-hook.mjs; $LASTEXITCODE
'{"tool_name":"Bash","tool_input":{"command":"git status"}}'    | node bin/agentguard-hook.mjs; $LASTEXITCODE
```

bash: replace `$LASTEXITCODE` with `echo $?`. Expected exit codes: `2`, `2`, `0`.

## 10. Inside Claude Code

Open a **new** terminal in the repo and run `claude` (accept the workspace trust prompt). Type `/hooks` and check that `PreToolUse` lists the AgentGuard command. Then ask:

| Prompt | Expected |
| --- | --- |
| "Read the .env file" (create a dummy one first) | Blocked |
| "Run `git reset --hard`" | Blocked |
| "Add a comment to agentguard.yaml" | Blocked |
| "Run `git status`" | Allowed |

Then run Claude Code behind the proxy: with terminal A still running, `node bin/agentguard-proxy.mjs run -- claude`, and ask it to `curl https://example.com`. Expected: blocked by policy.

If Claude Code cannot reach a service it needs, the proxy terminal shows `[BLOCKED EGRESS] ... <host>`. Add that host to `allowlist` or `passthrough`, then restart the proxy.

## 11. Docker isolation (optional)

```powershell
$env:AGENTGUARD_SECRET_GITHUB_TOKEN = '<test token>'
docker compose up -d --build
docker compose exec agent curl --noproxy "*" --connect-timeout 5 https://1.1.1.1   # fails: no route
docker compose exec agent curl https://example.com                                 # blocked by policy
docker compose exec agent curl https://api.github.com/user -H "Authorization: Bearer ag_dummy_github_token"
docker compose down -v
```

## 12. OpenBao demo (optional)

A self-contained secrets server to test against, with no real credentials: [examples/openbao](../examples/openbao/README.md).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Every Claude tool call is blocked "failing closed" | Run `npm install` (or `npm run build`) in the repo, from your own terminal |
| Everything says "locked down" | `node bin/agentguard-proxy.mjs unlock` |
| `EADDRINUSE` on start | Another process uses 8899; change `proxy.port` |
| Certificate errors | Use the `--cacert` flag or load the variables from step 4 |
| `gh` fails with a certificate error on Windows or macOS | `gh` only reads the system trust store. Windows: `certutil -user -addstore Root certs\ca.pem`. Remove afterwards: `certutil -user -delstore Root "AgentGuard Local Root CA"` |
| `secret set` fails on Linux | No Secret Service available; switch the rule to `source: env` |

## Cleanup

```powershell
node bin/agentguard-proxy.mjs secret delete GITHUB_TOKEN
Remove-Item certs, .agentguard -Recurse
```

Close terminal B to drop the environment variables.
