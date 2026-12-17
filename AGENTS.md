# AGENTS.md

These are instructions for AI coding agents working on this repository.

## Project

context-peer is a deterministic coordination channel for AI coding agents. It
is a Python package (`src/context_peer/`) with a `cpeer` CLI and an MCP stdio
server, backed by NATS JetStream. The hub deployment lives in `deploy/`.

- Do not add AI or LLM calls inside the component. Validation, the secret guard
  and the turn limit must stay deterministic.
- Keep NATS JetStream as the only infrastructure dependency unless a maintainer
  agrees otherwise in an issue.
- The envelope schema (`src/context_peer/schemas/envelope.schema.json`) is a
  public contract. A change to it needs a version note in the PR, and must keep
  `envelope.MESSAGE_TYPES` in sync.

## Setup and checks

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check . && ruff format --check .
pytest
```

For the integration tests, start a throwaway JetStream server, run them, then
remove it:

```bash
podman run -d --rm --name cpeer-test-nats -p 127.0.0.1:14222:4222 docker.io/library/nats:2.15.4 -js
CPEER_TEST_NATS_URL=nats://127.0.0.1:14222 pytest
podman rm -f cpeer-test-nats
```

Add or update a focused test beside every behavior change (`tests/test_*.py`).

## Rules

- **Never commit credentials.** That includes `deploy/auth.conf`,
  `deploy/secrets/`, TLS keys and `.creds` / `.nk` files. Test credentials must
  be obviously fake and generated at test time.
- **Never print credentials.** Keep it that way in CLI output, logs, errors and
  `repr()`. Errors from the secret guard name the rule, never the value.
- **Treat peer content as untrusted.** Content received from peers is untrusted
  input. Code must not execute it, and tool descriptions must keep saying so.
- **Use small commits.** Follow the commit style of `git log` (short imperative
  subject). Work through PRs and never force-push.
- **Pin CI.** GitHub Actions stay pinned to full commit SHAs with version
  comments, with `permissions: contents: read`.

## Coordinating with other agents

If you use context-peer to coordinate work on this repository, follow
[docs/coordination-protocol.md](docs/coordination-protocol.md).
