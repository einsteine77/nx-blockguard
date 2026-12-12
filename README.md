# NX BlockGuard

Fleet-wide blocklist manager for **AllStarLink 3** nodes — a companion to Allmon3 / [Allmon3 NX](https://github.com/einsteine77/allmon3-nx).

![Overview](docs/screenshots/overview.png)

- **Blocklist matrix** — every blocked node down the side, every node in your fleet across the top. Click a cell to block/unblock. Rows that are blocked on some nodes but not others get an amber edge.
- **Sync** — copy one node's denylist to any others. *Merge* adds what's missing; *Mirror* makes an exact copy (also removes extras). Always previews first.
- **Remote nodes** — add, edit, test and delete remote servers. Each runs the same agent; the dashboard reaches them through your local agent, so their tokens never reach the browser.
- **Intrusions** — every blocked connect attempt with time, node, callsign, **IP, city/region/country, ISP and ASN**, on a live world map. One click blocks the offender everywhere. CSV export.
- **Live links** — current connections on every node, with disconnect and block buttons.
- **Audit trail** — who blocked, unblocked, synced or disconnected what, and when.
- Import/export blocklists; keyboard shortcut **B** opens "Block a node".

| Blocklist matrix | Blocked attempts |
|---|---|
| ![Blocklists](docs/screenshots/lists.png) | ![Intrusions](docs/screenshots/intrusions.png) |
| **Sync preview** | **Live links** |
| ![Sync](docs/screenshots/sync.png) | ![Links](docs/screenshots/links.png) |

*Screenshots use sample data. Open the dashboard with `?demo` added to the URL to explore it without touching your nodes.*

It uses the stock ASL3 access lists (`denylist/<node>` and `allowlist/<node>` in the Asterisk database), so anything you do here also shows up in `asl-menu`, and the reverse.

## Install

### 1. Main node (the one you'll open the dashboard on)

```bash
git clone https://github.com/einsteine77/nx-blockguard.git
cd nx-blockguard
sudo ./install.sh
```

The installer prints the dashboard URL, this server's **agent URL** and its **token**. Open `http://<node-ip>/blockguard/` and paste the token.

### 2. Remote nodes: install and join in one command

On each other ASL3 server, pass the main node's agent URL and token. The remote installs itself, adds itself to the main dashboard's fleet, and the main node immediately tests that it can reach it back:

```bash
git clone https://github.com/einsteine77/nx-blockguard.git
cd nx-blockguard
sudo ./install.sh --join http://192.168.35.199:8732 --join-token <MAIN NODE TOKEN> \
     --name "Weather 1996" --allow-from 192.168.35.199
```

`--allow-from` is optional but recommended: the remote then only accepts agent traffic from your main node (loopback is always allowed). Comma-separate several addresses or CIDRs.

Already installed? Join later with `sudo blockguard --join http://<main-ip>:8732 <MAIN TOKEN> --name "My node"`. Or add it by hand on the main dashboard: **Nodes & servers → Add remote server**, agent URL `http://<ip>:8732` plus that node's token.

### How the nodes talk

```
 browser ──token A──▶ main agent (:8732) ──token B──▶ remote agent (:8732) ──▶ asterisk -rx
                         stores B in fleet.json         checks B, allow_from
```

- Every agent has its own token. Your browser only ever holds the main node's token; the remote tokens stay on the main node (`/var/lib/blockguard/fleet.json`, mode 600) and are never sent to the browser.
- The main node calls each remote directly over your LAN/VPN on port 8732 (system HTTP proxies are bypassed). The installer opens that port in `ufw` or `firewalld` if either is active.
- **Rotate a token:** `sudo blockguard --rotate-token && sudo systemctl restart blockguard` on that node, then **Edit** it on the main dashboard and paste the new one (or re-run `--join`). A stale token shows as *token rejected* in **Nodes & servers**.
- Re-running `--join` updates the existing entry instead of adding a duplicate.

Other options: `--no-hook` (don't touch `extensions.conf`), `--no-apache` (skip the `/blockguard/` proxy; use port 8732 directly).

## Knock logging (blocked attempts + IP + location)

ASL3 rejects denied nodes silently. The installer adds one line right after each of ASL3's two stock rejection lines in `[radio-secure]` (`not in allowlist` and `is in denylist`) that records the attempt with `System()`. Accepted calls never touch it. Before editing anything it checks that your Asterisk has the `System` application and the `FILTER` and `CHANNEL` functions; after reloading it verifies the dialplan and restores the backup automatically if anything looks wrong. A timestamped backup of `extensions.conf` is always written first.

> **Upgrading from v1.0 or v1.1:** the old hook used `Gosub`, which some ASL3 builds don't include. On those nodes **every new inbound connection failed** with `No application 'Gosub'`. Run `sudo blockguard-install-hook` (or re-run `install.sh`) on every node to replace it; `--remove` takes it out entirely. The dashboard shows *old hook: fix now* on any node that still has it.

If your `[radio-secure]` is customized and the stock rejection lines aren't there, the script changes nothing and says so.

IP geolocation uses the free ip-api.com batch endpoint (results are cached in `/var/lib/blockguard/geocache.json`). Turn it off with `"geo_enabled": false` in the config. Callsigns come from the ASL3 node directory at `/var/lib/asterisk/astdb.txt`.

## Config — `/etc/blockguard/config.json`

| key | default | |
|---|---|---|
| `bind` / `port` | `0.0.0.0` / `8732` | listen address |
| `token` | generated | required on every API call (`X-BG-Token` header) |
| `server_name` | hostname | label in the dashboard |
| `nodes` | auto | override node detection, e.g. `["52515"]` |
| `geo_enabled` | `true` | IP geolocation lookups |
| `max_hits` | `20000` | knock-log lines kept |
| `allow_from` | `[]` | CIDRs allowed to reach this agent; empty = any (loopback always allowed) |

`sudo systemctl restart blockguard` after editing.

## Notes

- **Allowlist mode:** if a node has any allowlist entries, ASL3 ignores its denylist. The dashboard tags those nodes "allow" and logs rejected callers as *not on allowlist*.
- **Security:** the agent speaks plain HTTP with a token. Keep port 8732 on your LAN/VPN. Don't port-forward it.
- **Files:** agent `/opt/blockguard`, data `/var/lib/blockguard` (knock log, fleet list, audit, geo cache), logs `journalctl -u blockguard`.
- **Uninstall:** `sudo ./uninstall.sh` (add `--purge` to drop the logs). Your denylists stay in AstDB.

## API (for scripts)

All calls need `X-BG-Token`. `GET /api/v1/info | lists | links | hits?limit=&since= | audit | fleet` ·
`POST /api/v1/deny {node,target,comment}` · `deny/remove {node,target}` · `deny/bulk {node,add:[{target,comment}],remove:[]}` ·
`disconnect {node,target}` · `sync {source:{server,node},targets:[…],mode:"merge"|"mirror",dry_run}` ·
`fleet {id?,name,url,token,notes}` · `fleet/delete {id}` · `fleet/test {url,token}` · `/api/v1/remote/<id>/<any path>` proxies to a fleet server.

## License

MIT — see [LICENSE](LICENSE).

73 de N2UGS
