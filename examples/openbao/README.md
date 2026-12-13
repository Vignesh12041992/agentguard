# OpenBao demo

An "agent" container reads a secret from [OpenBao](https://openbao.org) (the open-source Vault fork) while holding only a dummy token. Everything runs on your machine; nothing is published to the network.

```
agent  --(dummy token)-->  AgentGuard  --(real token, TLS)-->  OpenBao
```

Needs Docker (on Windows: Docker Desktop, running). Run from the repo root. The commands are the same in PowerShell and bash.

## Start

```bash
docker compose -f examples/openbao/docker-compose.yml up -d --build
docker compose -f examples/openbao/docker-compose.yml ps -a
```

`seed` should show `Exited (0)` and the other three should be running.

## Try it

Open a shell in the agent container:

```bash
docker compose -f examples/openbao/docker-compose.yml exec agent sh
```

Then, inside it:

| # | Command | Expected |
| --- | --- | --- |
| 1 | `echo $BAO_TOKEN` | `ag_dummy_bao_token` |
| 2 | `curl -sS -H "X-Vault-Token: $BAO_TOKEN" https://openbao:8200/v1/secret/data/demo` | The secret: `hello from OpenBao` |
| 3 | `curl -sS -H "X-Vault-Token: $BAO_TOKEN" https://openbao:8200/v1/auth/token/lookup-self` | Token details, with the real token shown as `[REDACTED_BY_AGENTGUARD]` |
| 4 | `curl -sS --noproxy "*" --connect-timeout 5 https://openbao:8200/v1/sys/health` | Fails: no direct route |
| 5 | `curl -sS http://example.com` | `blocked by policy` |
| 6 | `curl -sS -H "X-Key: AKIA_HONEY_9988776655" http://example.com` | `honey token detected` |
| 7 | Repeat command 2 | `locked down` |

Type `exit` to leave. To see what AgentGuard did:

```bash
docker compose -f examples/openbao/docker-compose.yml logs agentguard
```

## Stop and reset

```bash
docker compose -f examples/openbao/docker-compose.yml down -v
```

This also clears the lockdown.
