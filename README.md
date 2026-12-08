# OpenWrt Control Bot & Serverless Telegram Mini App

Telegram Bot and static Telegram Mini App (`webapp/`) for managing and monitoring OpenWrt routers, AdGuard Home, UniFi OS / Network Controller, Wake-on-LAN hosts, TOMZN WiFi ATS (Source A/B + 3-phase smart breakers), EcoFlow Delta2, and DTEK Outage Tracker analytics.

## Architecture Overview

1. **Outbound-Only by Default (`webapp.enabled: false`)**: The router does not expose any inbound HTTP/HTTPS port to the Internet.
2. **Static Mini App Frontend (`webapp/`)**: Modular HTML/CSS/ES-module SPA (`webapp/index.html`, `webapp/styles.css`, `webapp/app.js`, `webapp/js/*.js`) deployed to GitHub Pages via [`.github/workflows/deploy-pages.yml`](.github/workflows/deploy-pages.yml).
3. **Compressed State Snapshots (`state_codec.py`)**: On `/start` or `🔄 Refresh dashboard` (Обновить пульт), [`ControlPlane`](control_plane.py) aggregates role-filtered live status (`admin` vs `user`) and [`state_codec.py`](state_codec.py) encodes a budget-bounded snapshot token (`z.` gzip + base64url).
4. **Encrypted Background Relay RPC (`rpc_bridge.py`)**: [`ServerlessRpcBridge`](rpc_bridge.py) listens outbound on `ntfy.sh` for encrypted Mini App commands (`e1.` requests -> `e2.` gzip-compressed bounded `< 4 KB` replies) so clicks never close the Mini App or spam the Telegram chat.
5. **Unified Control Plane (`control_plane.py`) & Optional Local Server (`webapp_server.py`)**: Both Serverless RPC and Local Server Mode (`python3 main.py --webapp-only`) share the same RBAC, validation, audit logging (`AUDIT`), and snapshot logic via [`ControlPlane`](control_plane.py).

---

## Mini App Tabs

1. **🏠 Dashboard (`home`)** *(Whitelisted `user` & `admin`)*
   - **Home Power (ATS)** ([`ats_client.py`](ats_client.py)): TOMZN WiFi ATS (`Source A = DTEK` / `Source B = Management Company`), 3-phase voltage/current/power monitoring, optional Tuya EV charger DTEK-only control (`ats.ev_charger`: turns off when DTEK is lost, turns on 5 minutes after `Source A` returns, with a UI toggle persisted in `ats_state.json`), and short admin Telegram transition alerts (mode, reason, previous mode duration; no per-phase stats). Each admin can subscribe/unsubscribe to these alerts, and admins can add/remove extra chats/topics for the second bot, from the bot (`/ats_notify` or **⚡ АВР → 🔔 Уведомления**) or from the Mini App (**DTEK** tab → «Уведомления АВР»; stored in `ats_notify.json`, admins are subscribed by default). The second bot itself is configured via `ats.notify` (`bot_token`, `chat_id`, optional `thread_id`; or `ATS_NOTIFY_BOT_TOKEN`, `ATS_NOTIFY_CHAT_ID`, `ATS_NOTIFY_THREAD_ID` in `.env`).
   - **EcoFlow Delta2** ([`ecoflow_client.py`](ecoflow_client.py)): Battery SoC (main + extra battery), input/output watts, remaining time, and low-battery alerts via direct EcoFlow Developer Open API (`ECOFLOW_ACCESS_KEY` / `ECOFLOW_SECRET_KEY` in `settings.yaml` or `.env`).
   - **Guest Wi-Fi**: Unified status and a single global toggle button across OpenWrt guest interfaces (`wifinet5`, `wifinet6`) and UniFi Guest WLANs.
   - **AdGuard Home** ([`adguard_client.py`](adguard_client.py)): DNS filtering status, pause timer (`10m`, `30m`, `60m`), and query statistics.

2. **📡 Network & WOL (`network`)** *(Admin only)*
   - **OpenWrt Routers** ([`openwrt_client.py`](openwrt_client.py)): Uptime, CPU load, RAM usage, online client count, and confirmed reboot.
   - **Wake-on-LAN (WOL)**: Configured hosts with online/IP detection (via OpenWrt ARP/DHCP + UniFi telemetry) and 1-tap Magic Packet wake.
   - **UniFi Controller** ([`unifi_client.py`](unifi_client.py)): WLAN enable/disable toggles, AP/switch monitoring, status LED toggle, AP reboot, and PoE port power-cycling.

3. **⚡ DTEK (`dtek`)** *(Admin only, opt-in via `dtek.enabled: true`)*
   - **SQLite WAL Analytics** ([`dtek_client.py`](dtek_client.py)): Read-only stats for users, DAU/WAU, top commands/button clicks, popular queues, scraper cache status, and recent users (with `thread_id` when the `users` table has one).

4. **🔐 Access (`admin`)** *(Admin only)*
   - View your Telegram ID and manage authorized users in `whitelisted_users.txt` ([`auth.py`](auth.py)).

---

## Setup & Deployment

### Step 1: Publish Static Frontend
Push the repository to GitHub and enable **Settings → Pages → Build and deployment → GitHub Actions** so `./webapp` deploys via [`.github/workflows/deploy-pages.yml`](.github/workflows/deploy-pages.yml).

### Step 2: Configure `settings.yaml` (and optional `.env`)
Copy [`settings.yaml.example`](settings.yaml.example) to `settings.yaml` and set:
- `bot_token` and `admin_user_ids`
- `webapp.static_url` (your GitHub Pages / Cloudflare Pages URL)
- `routers`, and optional sections `adguard`, `unifi`, `dtek` (`enabled: true`), `wake_on_lan_hosts`, `ats` (can also load `ATS_IP`, `ATS_LOCAL_KEY`, `WITNESS_*`, `EV_CHARGER_*` from `.env`), `ecoflow` (can also load `ECOFLOW_ACCESS_KEY`, `ECOFLOW_SECRET_KEY`, `ECOFLOW_DEVICE_SN`, `ECOFLOW_REGION` from `.env`), `logging` (rotating file log in `log/bot.log`, disable with `logging.enabled: false`; bot tokens are redacted).

Keep secrets private (`chmod 600 settings.yaml .env`) and never commit them.

### Step 3: Run on OpenWrt
```bash
pip install -r requirements.txt
python3 main.py
```

Or install the provided `procd` service script from [`init/procd/telegram_bot_openwrt`](init/procd/telegram_bot_openwrt).

> Run only **one** instance per bot token (either the procd service or a manual `python3 main.py`), otherwise Telegram returns `409 Conflict`.

### Logging
By default the bot also writes a rotating log to `log/bot.log` next to `settings.yaml` (1 MiB × 3 backups). Configure or disable it in the `logging:` section (`enabled`, `dir`, `level`, `max_bytes`, `backup_count`). Bot tokens in URLs are redacted. ATS alert delivery is logged per recipient (log lines `Уведомление АВР отправлено ...` = "ATS notification sent", `Не удалось отправить ...` = "failed to send"), which helps to debug why an admin or the external chat did not receive an alert.

*(Optional local server / browser development mode)*:
```bash
TMA_DEV_MODE=1 python3 main.py --webapp-only
```

---

## Bot commands
`/help` shows the list for your role. Summary: `/start`, `/app`, `/help`, `/get_user_id`, `/ecoflow` (`/delta2`), `/cancel` for authorized users; admins also get `/ats` (`/power`), `/ats_notify`, `/dtek`, `/adduser <id>`, `/userdel <id>`, `/listusers`.

## Testing
```bash
python3 -m unittest discover -s tests -v
# or with pytest:
pytest -v
```

## Versioning & Releases

Versions are computed automatically by [GitVersion](https://gitversion.net/) (config: [`GitVersion.yml`](GitVersion.yml)). On every push to `main`, the [`release.yml`](.github/workflows/release.yml) workflow calculates the SemVer, creates a `vX.Y.Z` tag and publishes a GitHub Release with notes generated from commit messages.

Default bump is **patch**. Control it via commit messages (Conventional Commits style):

| Commit message | Bump |
|---|---|
| `fix: ...` | patch |
| `feat: ...` or `+semver: minor` | minor |
| `BREAKING CHANGE:` or `+semver: major` | major |
| `+semver: none` / `+semver: skip` | no bump |

Changes that touch only `README.md` / `LICENSE` do not trigger a release. A release can also be started manually via **Actions → Auto Release (GitVersion) → Run workflow**.

## License
MIT License — see [`LICENSE`](LICENSE).
