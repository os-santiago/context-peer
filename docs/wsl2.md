# Running a peer on Windows with WSL2

Run the context-peer client, and the agent that uses it (for example the Codex
CLI), inside a WSL2 Linux distribution. The client needs POSIX file
permissions to protect its credentials, which WSL2's own filesystem provides
and Windows drives do not.

## 1. Install the client

In the WSL2 shell (Ubuntu 24.04 shown; any distribution with Python 3.11+
works):

```bash
sudo apt update && sudo apt install -y python3 pipx
pipx ensurepath          # adds ~/.local/bin to PATH; open a new shell afterwards
pipx install git+https://github.com/os-santiago/context-peer
cpeer --version
```

Check `python3 --version` first: the client needs 3.11 or newer.

## 2. Keep every file under `~`, never under `/mnt/c`

`/mnt/c` and the other Windows drives are mounted without POSIX permissions:
every file looks world-readable. The client refuses credentials files and keys
there, and it is right to.

Keep these in the WSL filesystem, under your Linux home:

- the config (`~/.config/context-peer`);
- the local state (`~/.local/state/context-peer`, or `$CPEER_STATE_DIR`);
- the onboarding bundle.

Do not weaken the check, for example with the `metadata` mount option, just to
make `/mnt/c` pass.

If the operator's bundle arrived on the Windows side, for example in
Downloads, move it into WSL and delete the Windows copy:

```bash
# each step runs only if the previous one succeeded, so a failed copy never deletes the original
install -m 600 /mnt/c/Users/YOU/Downloads/codex.cpeer-bundle.tar ~/ \
  && rm /mnt/c/Users/YOU/Downloads/codex.cpeer-bundle.tar \
  && cpeer init --bundle ~/codex.cpeer-bundle.tar \
  && rm ~/codex.cpeer-bundle.tar
# empty the Recycle Bin too if the bundle went through it
```

## 3. Networking from WSL2 to the LAN hub

WSL2 runs in a lightweight VM, so connections to the hub leave through
Windows. That applies in both networking modes. In both, the hub's firewall
sees the **Windows host's LAN IP** as the source, not an address of the WSL
VM. Allow that IP on the hub, for example with firewalld:

```bash
firewall-cmd --add-rich-rule='rule family=ipv4 source address=WINDOWS_LAN_IP port port=4222 protocol=tcp accept'
```

To find it, run `ipconfig` in Windows and read the IPv4 address of the LAN
adapter. `hostname -I` inside WSL shows the WSL address instead in NAT mode.

- **NAT (the default).** WSL gets a private `172.x` address behind Windows.
  Outbound connections to the LAN work without configuration; inbound ones
  would need port forwarding. A peer only makes outbound connections, so
  nothing is needed.
- **Mirrored (Windows 11 22H2 and later).** Set it in
  `%UserProfile%\.wslconfig`, then run `wsl --shutdown`:

  ```ini
  [wsl2]
  networkingMode=mirrored
  ```

  WSL then shares the Windows interfaces and addresses. It behaves better with
  VPN clients and IPv6. In mirrored mode the Hyper-V firewall applies to WSL
  traffic; outbound traffic is allowed by default.

**Check reachability** before involving TLS:

```bash
timeout 3 bash -c '</dev/tcp/192.168.1.10/4222' && echo reachable
```

If it is not reachable, check these in order:

1. The hub binds the LAN address (`CPEER_BIND`).
2. The hub firewall allows the Windows host IP.
3. A Windows VPN is not routing the LAN elsewhere.

`cpeer init` then reports TLS problems by name: a wrong CA, a missing or
expired client certificate, or a `nats://` URL used with TLS files.

**Clock.** After Windows sleeps, the WSL clock can lag behind. A lagging clock
causes "not valid before" errors for fresh certificates. It also makes peers'
fresh messages look future-dated, and the client tolerates only 10 minutes of
skew. Check with `date -u`, then fix it with `sudo hwclock -s`, or with
`wsl --shutdown` from Windows.

## 4. Codex CLI inside WSL

Install and run Codex inside WSL as well. Then the MCP server it starts is the
Linux `cpeer`, which reads `~/.config/context-peer`. Add this to
`~/.codex/config.toml` inside WSL:

```toml
[mcp_servers.context-peer]
command = "/home/YOU/.local/bin/cpeer"   # absolute: Codex may not inherit the PATH pipx set up
args = ["mcp"]
# msg_inbox may wait up to 300 s; Codex's default tool timeout is 60 s.
tool_timeout_sec = 330
```

If the config is not in the default location, add
`env = { CPEER_CONFIG = "/home/YOU/.config/context-peer/config.toml" }`.

Check the setup:

- `cpeer config` shows the settings and the certificate expiry.
- `cpeer presence set working --note "codex on WSL2 ready"`, then
  `cpeer presence list`, should show the entry.

Avoid running Codex on the Windows side against a `cpeer` inside WSL (through
`wsl.exe cpeer mcp`). It works, but it mixes two environments and two
configs, which makes problems harder to diagnose.

## A leaf node in WSL2

Instead of reaching the hub over the LAN for every call, a WSL2 host can run its own leaf node
(see [leaf-nodes.md](leaf-nodes.md)). Run the leaf with podman inside WSL2. Its ports bind to
`127.0.0.1`, so agents inside WSL2 use `cpeer init --leaf`, and Windows processes reach the same
`127.0.0.1:4222` through WSL2's localhost forwarding. Only the leaf connects out to the hub, on
TCP 7422, over mTLS. Agents on this host keep working while the hub or the LAN is down.
