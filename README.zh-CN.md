<div align="center">

<img src="website/public/favicon.svg" width="80" height="80" alt="DaMail logo" />

# DaMail（多协议增强与极速同步版）

**把所有邮箱收进你自己的服务器，并安全地交给 AI Agent**

基于开源项目 [gopkg-dev/damail](https://github.com/gopkg-dev/damail) 二次增强的自托管多邮箱聚合与 AI 邮件中心，新增 `mail.com`、`Outlook REST v2.0`、`Proton Mail` 原生协议支持、快捷格式导入/导出、全协议 1 分钟内收件优化以及瞬时故障自动重试与告警防抖。

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) · [上游原项目](https://github.com/gopkg-dev/damail)

</div>

---

## 核心与增强特性

- **多协议邮箱统一聚合**
  - **IMAP / SMTP**：Gmail、iCloud、QQ / Foxmail、网易 163 / 126 / yeah.net、腾讯/阿里企业邮及任意标准 IMAP 邮箱。
  - **Microsoft Graph**：Outlook / Hotmail 官方 OAuth2 增量同步与收发。
  - **Outlook REST v2.0**：支持 `outlook.office.com` 作用域令牌（兼容 4 段式 `邮箱----密码----client_id----refresh_token` 导入），完整支持收发、附件、已读/星标、移动与彻底删除。
  - **mail.com 移动端协议**：支持收信、发信、附件、服务端已读/星标/回复状态双向同步、文件夹移动与彻底删除（需自行通过环境变量配置 `MAILCOM_MOBILE_OAUTH_AUTHORIZATION`）。
  - **Proton Mail 原生协议**：纯 TypeScript 代码直连，无需外部桥接程序；支持 SRP-6a 登录 / 网页 Session Fork 导入、本地 OpenPGP 私钥解密与签名、收发附件及服务端状态同步。
- **全协议 1 分钟内极速收件**
  - **标准实时 IDLE IMAP（Gmail、iCloud 等）**：保持原生 `IDLE` 实时推送。
  - **QQ / Foxmail / 163 / 126 / yeah.net 及不支持 IDLE 的 IMAP**：自动启用 **30 秒**轻量 `NOOP` + `STATUS (UIDNEXT, MESSAGES)` 收件箱探测 + 60 秒垃圾箱探测。
  - **Microsoft Graph / Outlook REST**：收件箱与垃圾箱 **30 秒**轮询。
  - **mail.com**：收件箱 **30 秒**、垃圾箱 **60 秒**轮询。
  - **Proton Mail**：收件箱与垃圾箱保持 **60 秒**轮询（避免触发服务端风控）。
- **快捷导入与导出**
  - 支持单条粘贴自动识别填充表单（`邮箱----密码`、`邮箱---密码`、微软 4 段式 OAuth），并支持批量/单条按快捷格式导出。
- **安全与稳定性增强**
  - `mail.com`、`Outlook REST`、`Proton` 均透传原始 `Authentication-Results`、`ARC-Authentication-Results`、`Return-Path`、`Reply-To`、`In-Reply-To`、`References`、`List-Unsubscribe` 等头部，完整接入 DaMail 原生钓鱼检测（SPF/DKIM/DMARC）、会话归并与一键退订。
  - 所有 HTTP 邮箱接口支持 `429 / 502 / 503 / 504` 与 Exchange 后端瞬时切换自动重试；瞬时网络错误连续失败 3 次才发告警通知，并优先使用 IPv4 DNS 解析。
- **AI、自动化与开放接口**
  - 支持 AI 分类/摘要/验证码提取/翻译/自然语言搜索、离线与 AI 钓鱼邮件检测、自动化规则、多渠道推送（Telegram / Bark / 钉钉 / 飞书 / 企业微信 / Webhook）、Streamable HTTP **MCP Server** 及 **REST API**（支持细粒度权限 API Key 与 MCP OAuth）。

## 快速部署（Docker 源码构建）

需要安装 Docker 与 Docker Compose：

```bash
git clone https://github.com/ErkundenSie/damail.git && cd damail
cp .env.example .env
```

编辑 `.env`，至少配置以下参数：
- `MASTER_KEY`：执行 `openssl rand -hex 32` 生成（**务必备份**，用于加密所有邮箱凭证）
- `POSTGRES_PASSWORD`：数据库密码
- `PUBLIC_URL`：对外访问地址（使用 HTTPS 时将 `COOKIE_SECURE=true`）
- `DAMAIL_VERSION=local`：与下方本地构建镜像标签保持一致
- *（可选，仅使用 `mail.com` 时需要）* 在 `docker-compose.yml` 的 `app` 环境变量中透传 `MAILCOM_MOBILE_OAUTH_AUTHORIZATION`

构建并启动：

```bash
docker build -t ghcr.io/gopkg-dev/damail:local .
docker compose up -d
```

启动后访问 `http://localhost:8787`（或你配置的 `PUBLIC_URL`）创建管理员账号并添加邮箱。

## 接入 AI Agent（MCP）

在网页端 **设置 → API Key** 创建按权限和邮箱范围限制的 Key（`read` / `organize` / `draft` / `send` / `automation`），然后填入客户端：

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

## 本地开发与测试

需要 Node.js 22+、pnpm 与 Docker：

```bash
cp .env.example .env
docker compose -f docker-compose.dev.yml -p damail-dev up -d
pnpm install
pnpm dev          # 后端 :8787，前端 :5180
pnpm typecheck    # 服务端与前端类型检查
pnpm test         # 运行前端与服务端单元测试
```

## 上游与参考项目

本项目基于并参考了以下开源项目，特此致谢并附上原始链接：

- **[gopkg-dev/damail](https://github.com/gopkg-dev/damail)** — 本项目的上游原仓库（MIT 协议），提供核心架构、Web 界面、IMAP/Graph 同步引擎、AI 分析、钓鱼检测、自动化与 MCP/REST API。
- **[openpgpjs/openpgpjs](https://github.com/openpgpjs/openpgpjs)** — 用于 Proton 邮件正文与附件的本地 OpenPGP 加解密及签名。
- **[ProtonMail/WebClients](https://github.com/ProtonMail/WebClients)** 与 **[emersion/hydroxide](https://github.com/emersion/hydroxide)** — Proton SRP-6a 认证、私钥解锁及 v4 邮件接口协议流程的开源参考（本项目以纯 TypeScript 原生实现，未引入或运行外部桥接进程）。
- **[postalsys/imapflow](https://github.com/postalsys/imapflow)** — 底层 IMAP 客户端库，支撑 IMAP 同步、IDLE 推送与轻量状态探测。
- **[honojs/hono](https://github.com/honojs/hono)** · **[drizzle-team/drizzle-orm](https://github.com/drizzle-team/drizzle-orm)** · **[modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk)** — 核心 HTTP、ORM 与 MCP 服务端基础依赖。

## 免责声明与许可证

- 新增的第三方邮箱适配（`mail.com`、`Outlook REST`、`Proton Mail`）仅供**个人自托管学习与使用**；本仓库不内置任何第三方私有 OAuth 密钥或个人凭证。
- 本项目沿用上游 [MIT License](LICENSE)，保留原项目版权声明。
