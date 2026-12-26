<div align="center">

<img src="website/public/favicon.svg" width="80" height="80" alt="DaMail logo" />

# DaMail (Multi-Protocol & Fast-Sync Edition)

**All your mailboxes on your own server, ready for AI agents.**

Self-hosted AI email hub built upon [gopkg-dev/damail](https://github.com/gopkg-dev/damail), extended with multi-protocol mailbox adapters (`mail.com`, `Outlook REST v2.0`, `Proton Mail`), quick account import/export, sub-minute sync polling, and transient-error resilience.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[简体中文](README.zh-CN.md) · [Upstream Project](https://github.com/gopkg-dev/damail)

</div>

---

## Core & Extended Capabilities

- **Multi-Protocol Mailboxes**
  - **IMAP / SMTP**: Gmail, iCloud, QQ Mail / Foxmail, NetEase 163 / 126 / yeah.net, Tencent & Alibaba Exmail, and any custom IMAP server.
  - **Microsoft Graph**: OAuth2 delta sync and sending for Outlook / Hotmail.
  - **Outlook REST v2.0**: Native support for `outlook.office.com` OAuth tokens (including 4-part `email----password----client_id----refresh_token` import) with read/send/attachments/flags/move/delete.
  - **mail.com Mobile API**: Full receive, send, attachments, bidirectional read/star/reply flags, folder move, and permanent delete (requires user-supplied `MAILCOM_MOBILE_OAUTH_AUTHORIZATION` env var).
  - **Proton Mail Native API**: Pure TypeScript SRP-6a auth / Session Fork import, client-side OpenPGP decryption & signing, incoming/outgoing attachments, and folder/flag/delete write-back without an external bridge.
- **Fast Arrival (< 1 min across all protocols)**
  - **Standard IDLE IMAP (Gmail, iCloud, etc.)**: Native real-time `IDLE` push.
  - **QQ / Foxmail / 163 / 126 / yeah.net & non-IDLE IMAP**: Lightweight **30s** `NOOP` + `STATUS (UIDNEXT, MESSAGES)` inbox probe + 60s junk probe.
  - **Microsoft Graph / Outlook REST**: **30s** inbox & junk polling.
  - **mail.com**: **30s** inbox polling, **60s** junk polling.
  - **Proton Mail**: **60s** inbox & junk polling (conservative interval to respect rate limits).
- **Quick Account Import & Export**
  - Single-line quick parsing (`email----password`, `email---password`, 4-part Microsoft OAuth format) and bulk/single export from Settings.
- **Security & Stability**
  - Preserves original `Authentication-Results`, `ARC-Authentication-Results`, `Return-Path`, `Reply-To`, `In-Reply-To`, `References`, and `List-Unsubscribe` headers across `mail.com`, `Outlook REST`, and `Proton` so DaMail's phishing detection (SPF/DKIM/DMARC), threading, and one-click unsubscribe work consistently.
  - Automatic retry on HTTP `429 / 502 / 503 / 504` and Exchange transient backend failover errors, 3-strike transient alert debounce, and IPv4-first DNS resolution.
- **AI, Automation & Open API**
  - Optional AI triage, verification-code extraction, summaries, translation, natural-language search, phishing detection, inbox rules, multi-channel notifications (Telegram / Bark / DingTalk / Feishu / WeCom / Webhook), Streamable HTTP **MCP Server**, and **REST API** with scoped API keys and OAuth.

## Quick Start (Docker)

Requires Docker and Docker Compose:

```bash
git clone https://github.com/ErkundenSie/damail.git && cd damail
cp .env.example .env
```

Edit `.env` and set at least:
- `MASTER_KEY` — generate with `openssl rand -hex 32` (**back this up**; it encrypts stored mailbox credentials)
- `POSTGRES_PASSWORD` — PostgreSQL password
- `PUBLIC_URL` — your external URL (set `COOKIE_SECURE=true` when serving over HTTPS)
- `DAMAIL_VERSION=local` — match the locally built image tag below
- *(Optional, only for `mail.com`)* `MAILCOM_MOBILE_OAUTH_AUTHORIZATION` — pass through to the `app` service in `docker-compose.yml`

Build and start:

```bash
docker build -t ghcr.io/gopkg-dev/damail:local .
docker compose up -d
```

Open `http://localhost:8787` (or your configured `PUBLIC_URL`) to initialize the admin account and add mailboxes.

## Connect an AI Agent (MCP)

Create a scoped API key in **Settings → API keys** (`read`, `organize`, `draft`, `send`, `automation`), then configure your MCP client:

```json
{
  "mcpServers": {
    "damail": {
      "type": "http",
      "url": "https://mail.example.com/mcp",
      "headers": { "Authorization": "Bearer dm_xxx" }
    }
  }
}
```

## Local Development

Requires Node.js 22+, pnpm, and Docker:

```bash
cp .env.example .env
docker compose -f docker-compose.dev.yml -p damail-dev up -d
pnpm install
pnpm dev          # API on :8787, Web UI on :5180
pnpm typecheck    # TypeScript check for server & web
pnpm test         # Run web & server unit tests
```

## Upstream & Referenced Projects

This repository is modified from and references the following open-source projects:

- **[gopkg-dev/damail](https://github.com/gopkg-dev/damail)** — Original DaMail project (MIT License): core architecture, Web UI, IMAP/Graph sync engine, AI pipeline, phishing detection, automation, and MCP/REST API.
- **[openpgpjs/openpgpjs](https://github.com/openpgpjs/openpgpjs)** — OpenPGP implementation used for client-side Proton message/attachment decryption and signing.
- **[ProtonMail/WebClients](https://github.com/ProtonMail/WebClients)** & **[emersion/hydroxide](https://github.com/emersion/hydroxide)** — Protocol reference for Proton SRP-6a authentication, mailbox key unlocking, and Proton Mail v4 API flows (implemented natively in TypeScript without running an external bridge).
- **[postalsys/imapflow](https://github.com/postalsys/imapflow)** — Modern IMAP client library powering IMAP sync, IDLE, and lightweight status probing.
- **[honojs/hono](https://github.com/honojs/hono)** · **[drizzle-team/drizzle-orm](https://github.com/drizzle-team/drizzle-orm)** · **[modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk)** — Core HTTP, database, and MCP framework dependencies.

## Disclaimer & License

- Extended adapters (`mail.com`, `Outlook REST`, `Proton Mail`) interact with third-party mail endpoints for **personal self-hosted use only**. This repository does **not** bundle any private OAuth secrets or personal credentials.
- Licensed under the [MIT License](LICENSE), retaining the original upstream copyright notice.
