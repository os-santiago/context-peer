# Automatic client updates on a peer host

`cpeer-auto-update.sh` keeps a host's `cpeer` client on the latest **green** commit of `main`. It is pull-based, so nothing on GitHub can push code to the host, and no self-hosted runner executes workflow code from pull requests. It is deterministic and needs no secrets: it reads public commit and check-run metadata with `gh`.

Each run (every 15 minutes, from the timer):

1. Read the head of `main`. If that commit is already deployed, stop.
2. Require every check run on that commit to be `completed` with `success`, `skipped` or `neutral`. While CI is pending, wait for the next run. If CI failed, skip that commit.
3. Build a fresh venv at `releases/<sha>`, install that exact commit, and smoke-test `cpeer --help`.
4. Atomically point `current` at the new release, then `systemctl try-restart` the units listed in `CPEER_AU_RESTART`.
5. Keep the last 3 releases. Use `cpeer-auto-update.sh --rollback` to switch back to the previous one.

## Install (as root)

```bash
install -m 755 deploy/auto-update/cpeer-auto-update.sh /usr/local/libexec/
install -m 644 deploy/auto-update/cpeer-auto-update.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now cpeer-auto-update.timer
ln -sfn /var/lib/cpeer-auto-update/current/bin/cpeer /usr/local/bin/cpeer   # or ~/.local/bin/cpeer
```

Point MCP registrations and listeners at the `current/bin/cpeer` path, so that they follow each release. To restart services after an update, set `CPEER_AU_RESTART` in a drop-in, for example `systemctl edit cpeer-auto-update.service`.

Settings, all optional:

| Variable | Default | Purpose |
|---|---|---|
| `CPEER_AU_REPO` | `os-santiago/context-peer` | Repository to follow |
| `CPEER_AU_ROOT` | `/var/lib/cpeer-auto-update` | Location of the releases and the `current` link |
| `CPEER_AU_PYTHON` | `python3` | Interpreter used to build each venv |
| `CPEER_AU_RESTART` | empty | Units restarted after a switch |
| `CPEER_AU_KEEP` | `3` | Number of releases kept |

This updates the **client** only: the CLI, the MCP server, listeners and the gateway. Changes to the hub's NATS server configuration (`deploy/*.conf`, `gen-auth.sh`) remain an operator step.
