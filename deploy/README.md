# EasyTier Production Ops Scripts (Headless / No `easytier-web`)

This directory provides self-contained scripts and configuration templates for operating EasyTier on Linux (`systemd`) and OpenWrt (`procd`) without `easytier-web`.

## Contents

| Path | Purpose |
| --- | --- |
| `install-linux.sh` | Initial Linux (`systemd`) installer with SHA256 verification and locked-down `/etc/easytier` permissions. |
| `upgrade.sh` | Universal one-click self-upgrade script for Linux (`systemd`) and OpenWrt (`procd`), with SHA256 verification, `--dry-run`, `--rollback`, and automatic rollback on health probe failure. |
| `vnstat-relay-guard.sh` | Monthly traffic circuit breaker powered by `vnstat`, with soft webhook alerts and hard `disable_relay_data = true` cutoff. |
| `dns-txt-publish.sh` | Signed/encrypted DNS TXT discovery record publisher (`easytier-cli disc publish`). |
| `openwrt/easytier.init` | OpenWrt `procd` init script (`/etc/init.d/easytier`). |
| `cat-proxy/config.yaml.example` | Complete `cat_proxy` YAML template aligned with `easytier-core/src/cat_proxy`. |
| `cat-proxy/rules/10-custom.list.example` | Clash classical rule list example for `cat_proxy`. |

---

## 1. Self-Upgrade (`upgrade.sh`)

Automatically detects OS (`linux` / `openwrt`), architecture (`x86_64` / `aarch64` / `armv7` / `mipsel`), and libc (`gnu` / `musl`), downloads the matching release archive + `SHA256SUMS`, verifies the checksum, backs up existing binaries, swaps binaries atomically, restarts the service, and verifies `easytier-cli --version` plus service liveness. If verification fails, it automatically rolls back the previous binaries and restarts the service.

```sh
# Preview upgrade plan (no changes made)
./deploy/upgrade.sh --version latest --dry-run

# Upgrade to a specific release tag
sudo ./deploy/upgrade.sh --version 20261213.2 --repo xjoker/EasyTier

# Upgrade to the latest release
sudo ./deploy/upgrade.sh --version latest

# Manual rollback to the previous backup
sudo ./deploy/upgrade.sh --rollback
```

Key options:
- `--repo OWNER/REPO` (default: `xjoker/EasyTier`)
- `--version TAG|latest` (default: `latest`)
- `--bin-dir DIR` (default: `/usr/local/bin` on Linux, `/usr/bin` on OpenWrt)
- `--service NAME` (default: `easytier`)
- `--backup-dir DIR` (default: `/etc/easytier/.backup`)

---

## 2. Monthly Traffic Relay Guard (`vnstat-relay-guard.sh`)

Prevents low-bandwidth VPS nodes from exhausting their monthly transfer quota by forwarding relay traffic.

- **Soft threshold** (`--warn-pct`, default `80`): sends a one-time monthly alert via configured webhooks (with state file deduplication).
- **Hard threshold** (`--cutoff-pct`, default `95`): atomically sets `disable_relay_data = true` under `[flags]` in EasyTier's TOML config (idempotent, preserving all other settings) and reloads the EasyTier service.
- **Auto-restore** (`--auto-restore`): when a new billing month resets traffic below `--warn-pct`, restores `disable_relay_data = false` and reloads the service.

```bash
# Example cron entry (every 15 minutes)
# Put webhook secrets in a root-only env file (mode 0600), never commit real tokens.
*/15 * * * * . /etc/easytier/guard.env && /usr/local/sbin/vnstat-relay-guard.sh \
  --iface eth0 --limit-gb 1000 --direction total \
  --warn-pct 80 --cutoff-pct 95 \
  --config /etc/easytier/easytier.toml \
  --auto-restore
```

Optional webhook environment variables (placeholders):

```bash
# Telegram
TG_BOT_TOKEN="<YOUR_TELEGRAM_BOT_TOKEN>"
TG_CHAT_ID="<YOUR_TELEGRAM_CHAT_ID>"

# Feishu / Lark
FEISHU_WEBHOOK_URL="https://open.feishu.cn/open-apis/bot/v2/hook/<YOUR_HOOK_ID>"

# Bark
BARK_URL="https://api.day.app/<YOUR_BARK_KEY>"
```

Offline testing with mock `vnstat --json` data:

```bash
./deploy/vnstat-relay-guard.sh \
  --mock-vnstat-json /tmp/mock-vnstat.json \
  --limit-gb 1000 --config /tmp/test-config.toml \
  --state-file /tmp/test-guard.state --no-reload
```

---

## 3. `cat_proxy` Rule Routing (`cat-proxy/`)

Copy the example directory to `/etc/easytier/cat-proxy/` and customize exit node virtual IPs and rules:

```bash
install -d -m 0700 /etc/easytier/cat-proxy/rules
cp deploy/cat-proxy/config.yaml.example /etc/easytier/cat-proxy/config.yaml
cp deploy/cat-proxy/rules/10-custom.list.example /etc/easytier/cat-proxy/rules/10-custom.list
```

Reference it in `/etc/easytier/easytier.toml` (or `/etc/easytier/config.toml`):

```toml
cat_proxy_config = "/etc/easytier/cat-proxy/config.yaml"
```

Or override via environment variables in `/etc/easytier/easytier.env`:

```bash
ET_CAT_PROXY_CONFIG=/etc/easytier/cat-proxy/config.yaml
ET_CAT_PROXY_ENABLED=true
```

Verify rules offline before restarting EasyTier:

```bash
easytier-cli cat-proxy explain --config /etc/easytier/cat-proxy/config.yaml openai.com
easytier-cli cat-proxy explain --config /etc/easytier/cat-proxy/config.yaml github.com
easytier-cli cat-proxy explain --config /etc/easytier/cat-proxy/config.yaml 198.51.100.42
```

---

## 4. OpenWrt 25 APKv3 & LuCI Workbench (`openwrt/`)

Every GitHub Release attaches 5 genuine OpenWrt 25 APKv3 packages verified in `SHA256SUMS`:

- **All-in-one bundle** (static `easytier-core` + `easytier-cli` + LuCI workbench + `rpcd` + init + updater):
  - `easytier-openwrt-<TAG>-aarch64.apk`
  - `easytier-openwrt-<TAG>-x86_64.apk`
  - `easytier-openwrt-<TAG>-armv7.apk`
  - `easytier-openwrt-<TAG>-mipsel.apk`
- **Standalone LuCI frontend** (updates UI/rpcd/scripts without touching binaries or dropping tunnels):
  - `luci-app-easytier-<TAG>-noarch.apk`

Install on OpenWrt 25 (`apk`):

```sh
# All-in-one install (replace <TAG> and <ARCH>, e.g. aarch64 / x86_64)
apk add --allow-untrusted easytier-openwrt-<TAG>-<ARCH>.apk

# Or upgrade only the LuCI frontend later
apk add --allow-untrusted luci-app-easytier-<TAG>-noarch.apk
```

After installation, open **Services → EasyTier** in LuCI (`Overview`, `CatProxy`, `Mesh & Proxy`, `Logs & Guard`). Future upgrades can be triggered directly from the **Overview** page against GitHub Releases (with SHA256 verification).
