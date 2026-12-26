import { and, desc, eq, inArray, isNull, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import { requireSession, type AppEnv } from '../auth/index.js';
import { config } from '../config.js';
import { toolCatalog } from '../mcp/server.js';
import { db } from '../db/index.js';
import { accounts, apiKeys, folders, proxies, type SendAlias } from '../db/schema.js';
import { audit } from '../lib/audit.js';
import { decryptSecret, encryptSecret, generateApiKey, sha256 } from '../lib/crypto.js';
import { syncEngine } from '../sync/engine.js';
import { describeGraphError, graphJson } from '../sync/graph.js';
import { testImapConnection } from '../sync/imap.js';
import { clearMailcomTokenCache, decodeMailcomSecret, encodeMailcomSecret, testMailcomConnection } from '../sync/mailcom.js';
import { describeOutlookRestError, outlookRestJson, testOutlookRestWithToken } from '../sync/outlook-rest.js';
import {
  clearProtonCache,
  consumePendingProtonSession,
  decodeProtonSecret,
  describeProtonError,
  encodeProtonSecret,
  protonLogin,
  testProtonConnection,
} from '../sync/proton.js';
import {
  accountCredentials,
  clearOAuthTokenCache,
  encodeDirectGraphSecret,
  exportOAuthAccountParts,
  resolveDirectMicrosoftToken,
  testDirectGraphToken,
  type Credentials,
} from '../services/oauth.js';
import { testSmtpConnection } from '../services/send.js';
import { accountsUsingProxy, listProxies, proxyInput, proxyUrl, proxyUrlById, proxyValues, publicProxy, testProxy } from '../services/proxy.js';
import { providers } from '../sync/providers.js';
import { isGmailAllMail } from '../sync/status.js';
import { iconDomain, senderIcon } from '../services/sender-icons.js';
import { L } from '../i18n/index.js';
import { removeAccountRaw } from '../services/raw-gc.js';
import { accountOrder, saveAccountOrder } from '../services/account-order.js';

const sendAliasInput = z.object({
  email: z
    .string()
    .trim()
    .email({ error: () => L('别名邮箱格式不正确', 'Invalid alias email address') }),
  name: z.string().trim().max(100).nullish(),
});

const accountInput = z.object({
  name: z.string().trim().min(1).max(100),
  email: z
    .string()
    .trim()
    .email({ error: () => L('邮箱格式不正确', 'Invalid email address') }),
  displayName: z.string().trim().max(100).nullish(),
  aliases: z.array(sendAliasInput).max(50).default([]),
  provider: z.string().default('custom'),
  protocol: z.enum(['imap', 'graph', 'mailcom_mobile', 'proton', 'outlook_rest']).optional(),
  color: z.string().nullish(),
  imapHost: z.string().trim().default(''),
  imapPort: z.coerce.number().int().min(1).max(65535).default(993),
  imapSecure: z.boolean().default(true),
  smtpHost: z.string().trim().nullish(),
  smtpPort: z.coerce.number().int().min(1).max(65535).nullish(),
  smtpSecure: z.boolean().nullish(),
  username: z.string().trim().min(1),
  secret: z.string().optional(),
  oauthClientId: z.string().trim().max(300).optional(),
  oauthRefreshToken: z.string().trim().max(4000).optional(),
  protonHvToken: z.string().trim().max(500).optional(),
  protonHvMethod: z.string().trim().max(50).optional(),
  protonTotp: z.string().trim().max(32).optional(),
  protonSessionId: z.string().trim().max(100).optional(),
  protonSessionToken: z.string().trim().max(4000).optional(),
  // 0 表示全部历史；显式天数仍保留合理上限。
  syncSinceDays: z.coerce.number().int().min(0).max(36500).default(90),
  // 轮询间隔（秒），null 用默认；最短 1 分钟，避免频繁连接被邮件服务商限流
  pollIntervalSec: z
    .number()
    .int()
    .min(60, { error: () => L('同步间隔至少 1 分钟', 'The sync interval must be at least 1 minute') })
    .max(86_400)
    .nullish(),
  proxyId: z.number().int().positive().nullish(),
  enabled: z.boolean().default(true),
});

// 汇总文件夹里的邮件都是其他文件夹里的副本，批量开启时跳过。
// Gmail 的「重要」没有识别出用途，但 [Gmail] 下面除了系统文件夹只有它
const isAggregate = sql`(coalesce(${folders.specialUse}, '') IN ('\\All', '\\Flagged')
  OR (${folders.specialUse} IS NULL AND ${folders.path} ~ '^\\[(Gmail|Google Mail)\\]/'))`;

// 与 isGmailAllMail 一致
const isGmailAll = sql`(${folders.specialUse} = '\\All' AND ${folders.path} ~ '^\\[(Gmail|Google Mail)\\]/')`;

const API_SCOPES = ['read', 'organize', 'draft', 'send', 'automation'] as const;

const accountUpdate = accountInput.partial().extend({
  // Zod 4 的 optional 字段仍会应用内层 default；PATCH 缺失字段必须保持原值。
  aliases: accountInput.shape.aliases.unwrap().optional(),
  provider: accountInput.shape.provider.unwrap().optional(),
  imapHost: accountInput.shape.imapHost.unwrap().optional(),
  imapPort: accountInput.shape.imapPort.unwrap().optional(),
  imapSecure: accountInput.shape.imapSecure.unwrap().optional(),
  syncSinceDays: accountInput.shape.syncSinceDays.unwrap().optional(),
  enabled: accountInput.shape.enabled.unwrap().optional(),
  secret: z.string().optional(),
});

function normalizeAliases(
  list: z.infer<typeof sendAliasInput>[],
  primaryEmail: string,
): { ok: true; aliases: SendAlias[] } | { ok: false; error: string } {
  const primary = primaryEmail.toLowerCase();
  const seen = new Set<string>();
  const out: SendAlias[] = [];
  for (const item of list) {
    const email = item.email.trim().toLowerCase();
    if (email === primary) {
      return { ok: false, error: L(`发件别名不能与主邮箱相同：${email}`, `Sending alias cannot match the primary email: ${email}`) };
    }
    if (seen.has(email)) {
      return { ok: false, error: L(`发件别名重复：${email}`, `Duplicate sending alias: ${email}`) };
    }
    seen.add(email);
    const name = item.name?.trim();
    out.push(name ? { email, name } : { email });
  }
  return { ok: true, aliases: out };
}

function publicAccount(a: typeof accounts.$inferSelect) {
  const { secretEnc: _secret, ...rest } = a;
  return rest;
}

function badRequest(err: z.ZodError) {
  return { error: err.issues[0]?.message ?? L('参数错误', 'Invalid parameters') };
}

export const adminRoutes = new Hono<AppEnv>()
  .use(requireSession())
  .get('/providers', (c) => c.json(providers))
  // 邮箱表单里「同步间隔：默认（N 分钟）」用
  .get('/sync-defaults', (c) => c.json({ pollIntervalSec: Math.round(config.pollIntervalMs / 1000) }))

  // 发件人品牌图标，查不到时前端显示名字首字母
  .get('/icons/:domain', async (c) => {
    const domain = iconDomain(c.req.param('domain'));
    const headers = { 'content-security-policy': "default-src 'none'" };
    if (!domain) return c.body(null, 404, { ...headers, 'cache-control': 'private, max-age=604800' });
    try {
      const icon = await senderIcon(domain);
      if (!icon) return c.body(null, 404, { ...headers, 'cache-control': 'private, max-age=86400' });
      return c.body(new Uint8Array(icon.body), 200, { ...headers, 'content-type': icon.type, 'cache-control': 'private, max-age=604800' });
    } catch {
      return c.body(null, 502, headers);
    }
  })

  .get('/accounts', async (c) => {
    const rows = await db.select().from(accounts).orderBy(...accountOrder(c.var.auth.userId));
    return c.json(rows.map(publicAccount));
  })
  .post('/accounts/export', async (c) => {
    const parsed = z
      .object({ ids: z.array(z.number().int().positive()).max(500).optional() })
      .safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const ids = parsed.data.ids?.length ? [...new Set(parsed.data.ids)] : null;
    const rows = ids
      ? await db.select().from(accounts).where(inArray(accounts.id, ids)).orderBy(...accountOrder(c.var.auth.userId))
      : await db.select().from(accounts).orderBy(...accountOrder(c.var.auth.userId));

    const items = await Promise.all(
      rows.map(async (a) => {
        if (a.authType === 'oauth2') {
          const parts = await exportOAuthAccountParts(a);
          return {
            id: a.id,
            email: a.email,
            protocol: a.protocol,
            authType: a.authType,
            hasPassword: Boolean(parts.password),
            line: `${a.email}----${parts.password}----${parts.clientId}----${parts.refreshToken}`,
          };
        }
        let password = '';
        if (a.protocol === 'mailcom_mobile') {
          password = decodeMailcomSecret(a.secretEnc).password ?? '';
        } else if (a.protocol === 'proton') {
          password = decodeProtonSecret(a.secretEnc).password ?? '';
        } else {
          password = decryptSecret(a.secretEnc);
        }
        return {
          id: a.id,
          email: a.email,
          protocol: a.protocol,
          authType: a.authType,
          hasPassword: Boolean(password),
          line: `${a.email}----${password}`,
        };
      }),
    );

    audit(`user:${c.var.auth.userId}`, 'accounts.export', {
      detail: { count: items.length, ids: items.map((x) => x.id) },
    });
    c.header('cache-control', 'no-store');
    return c.json({ items, text: items.map((x) => x.line).join('\n') });
  })
  .put('/accounts/order', async (c) => {
    const parsed = z.object({ ids: z.array(z.number().int().positive()) }).safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const { ids } = parsed.data;
    if (new Set(ids).size !== ids.length) return c.json({ error: L('邮箱不能重复', 'Duplicate mail accounts') }, 400);
    if (!(await saveAccountOrder(c.var.auth.userId, ids))) {
      return c.json({ error: L('邮箱列表已变更，请重新排序', 'The account list has changed. Please reorder it again.') }, 409);
    }
    return c.json({ ok: true });
  })
  .post('/accounts/test', async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const existing = body.id ? await db.query.accounts.findFirst({ where: eq(accounts.id, Number(body.id)) }) : undefined;
    const proxyId = Number(body.proxyId) || null;
    const proxy = await proxyUrlById(proxyId);

    // 直接传入微软 client_id + refresh_token 测试（自动识别 Graph / Outlook REST v2.0 / Outlook IMAP XOAUTH2）
    if (body.oauthClientId && body.oauthRefreshToken) {
      try {
        const res = await testDirectGraphToken({
          email: body.email ? String(body.email) : existing?.email,
          clientId: String(body.oauthClientId),
          refreshToken: String(body.oauthRefreshToken),
          proxyId,
        });
        if (res.protocol === 'outlook_rest') {
          const rest = await testOutlookRestWithToken(res.accessToken, proxy);
          return c.json({ ok: true, graph: true, folders: rest.folders, idle: false, condstore: false });
        }
        if (res.protocol === 'imap') {
          const email = String(body.email || existing?.email || '').trim();
          const imapRes = await testImapConnection({
            host: 'outlook.office365.com',
            port: 993,
            secure: true,
            username: email,
            accessToken: res.accessToken,
            proxy,
          });
          if (!imapRes.ok) return c.json(imapRes);
          const smtp = await testSmtpConnection({
            host: 'smtp.office365.com',
            port: 587,
            secure: false,
            username: email,
            accessToken: res.accessToken,
            proxy,
          });
          return c.json({ ...imapRes, smtp });
        }
        return c.json({ ok: true, graph: true, folders: res.folders, idle: false, condstore: false });
      } catch (err) {
        return c.json({ ok: false, error: describeGraphError(err) });
      }
    }

    const effectiveProtocol =
      body.protocol ??
      (body.provider === 'mailcom' ? 'mailcom_mobile' : body.provider === 'proton' ? 'proton' : existing?.protocol ?? 'imap');

    // Proton 原生加密协议测试（支持 9001 人机验证回传与会话复用）
    if (effectiveProtocol === 'proton') {
      const email = String(body.email || existing?.email || '').trim();
      if (!email) return c.json({ ok: false, error: L('请填写邮箱地址', 'Enter the email address') }, 400);
      return c.json(
        await testProtonConnection({
          email,
          password: body.secret ? String(body.secret) : undefined,
          existingAccount: existing ? { ...existing, proxyId } : undefined,
          proxy,
          hvToken: body.protonHvToken ? String(body.protonHvToken) : undefined,
          hvMethod: body.protonHvMethod ? String(body.protonHvMethod) : undefined,
          totp: body.protonTotp ? String(body.protonTotp) : undefined,
          sessionToken: body.protonSessionToken ? String(body.protonSessionToken) : undefined,
        }),
      );
    }

    // mail.com 移动端协议测试
    if (effectiveProtocol === 'mailcom_mobile') {
      const email = String(body.email || existing?.email || '').trim();
      if (!email) return c.json({ ok: false, error: L('请填写邮箱地址', 'Enter the email address') }, 400);
      let password = body.secret ? String(body.secret) : undefined;
      let refreshToken: string | undefined;
      if (!password && existing?.protocol === 'mailcom_mobile') {
        const stored = decodeMailcomSecret(existing.secretEnc);
        password = stored.password;
        refreshToken = stored.refreshToken;
      }
      return c.json(await testMailcomConnection({ email, password, refreshToken, proxy }));
    }

    // 编辑已有账户时可以不重新输入密码
    let creds: Credentials | undefined = body.secret ? { password: String(body.secret) } : undefined;
    if (!creds && existing) {
      // Graph / Outlook REST 账户没有 IMAP/SMTP，直接列文件夹试一下（代理按表单里当前选的）
      if (existing.protocol === 'outlook_rest') {
        try {
          const page = await outlookRestJson<{ value?: Array<{ DisplayName: string }> }>(
            { ...existing, proxyId },
            '/me/mailFolders?$top=100',
          );
          return c.json({ ok: true, graph: true, folders: (page.value ?? []).map((f) => ({ path: f.DisplayName })), idle: false, condstore: false });
        } catch (err) {
          return c.json({ ok: false, error: describeOutlookRestError(err) });
        }
      }
      if (existing.protocol === 'graph') {
        try {
          const page = await graphJson<{ value: Array<{ displayName: string }> }>(
            { ...existing, proxyId },
            '/me/mailFolders?$select=displayName&$top=100',
          );
          return c.json({ ok: true, graph: true, folders: page.value.map((f) => ({ path: f.displayName })), idle: false, condstore: false });
        } catch (err) {
          return c.json({ ok: false, error: describeGraphError(err) });
        }
      }
      try {
        creds = await accountCredentials(existing);
      } catch (err) {
        return c.json({ ok: false, error: (err as Error).message });
      }
    }
    if (!body.imapHost || !body.username || !creds)
      return c.json({ ok: false, error: L('请填写服务器、用户名和授权码', 'Enter the server, username and authorization code') }, 400);
    const result = await testImapConnection({
      host: String(body.imapHost),
      port: Number(body.imapPort ?? 993),
      secure: body.imapSecure !== false,
      username: String(body.username),
      ...creds,
      proxy,
    });
    if (!result.ok || !body.smtpHost) return c.json(result);
    const smtp = await testSmtpConnection({
      host: String(body.smtpHost),
      port: Number(body.smtpPort ?? 465),
      secure: body.smtpSecure !== false,
      username: String(body.username),
      ...creds,
      proxy,
    });
    return c.json({ ...result, smtp });
  })
  .post('/accounts', async (c) => {
    const parsed = accountInput.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const { secret, aliases, oauthClientId, oauthRefreshToken, protonHvToken, protonHvMethod, protonTotp, protonSessionId, protonSessionToken, protocol: rawProtocol, ...data } = parsed.data;
    const primaryEmail = data.email.toLowerCase();
    const normalized = normalizeAliases(aliases, primaryEmail);
    if (!normalized.ok) return c.json({ error: normalized.error }, 400);

    const hasDirectGraph = Boolean(oauthClientId && oauthRefreshToken);
    let protocol = hasDirectGraph
      ? 'graph'
      : rawProtocol ?? (data.provider === 'mailcom' ? 'mailcom_mobile' : data.provider === 'proton' ? 'proton' : 'imap');

    let authType = 'password';
    let secretEnc: string;
    let imapHost = data.imapHost;
    let imapPort = data.imapPort;
    let imapSecure = data.imapSecure;
    let smtpHost = data.smtpHost;
    let smtpPort = data.smtpPort;
    let smtpSecure = data.smtpSecure;

    if (hasDirectGraph) {
      try {
        const resolved = await resolveDirectMicrosoftToken({
          clientId: oauthClientId!,
          refreshToken: oauthRefreshToken!,
          proxyId: data.proxyId ?? null,
        });
        protocol = resolved.protocol;
        authType = 'oauth2';
        secretEnc = encodeDirectGraphSecret({
          clientId: oauthClientId!,
          refreshToken: resolved.refreshToken,
          accessToken: resolved.accessToken,
          expiresAt: resolved.expiresAt,
          tenant: resolved.tenant,
          scope: resolved.scope,
          password: secret || undefined,
        });
      } catch (err) {
        return c.json({ error: describeGraphError(err) }, 400);
      }
      imapHost = 'outlook.office365.com';
      imapPort = 993;
      imapSecure = true;
      smtpHost = 'smtp.office365.com';
      smtpPort = 587;
      smtpSecure = false;
    } else if (protocol === 'graph') {
      return c.json({ error: L('请提供 Microsoft Graph 的 client_id 和 refresh_token', 'Enter the Microsoft Graph client_id and refresh_token') }, 400);
    } else if (protocol === 'mailcom_mobile') {
      if (!secret) {
        return c.json({ error: L('请填写 mail.com 邮箱密码', 'Enter the mail.com mailbox password') }, 400);
      }
      secretEnc = encodeMailcomSecret({ password: secret });
      imapHost = imapHost || 'hsp2.mail.com';
      imapPort = imapPort || 443;
      imapSecure = true;
    } else if (protocol === 'proton') {
      const reused = protonSessionId ? consumePendingProtonSession(protonSessionId, primaryEmail) : null;
      if (reused) {
        secretEnc = encodeProtonSecret({
          password: reused.password,
          uid: reused.uid,
          accessToken: reused.accessToken,
          refreshToken: reused.refreshToken,
          expiresAt: reused.expiresAt,
        });
      } else {
        if (!secret) {
          return c.json({ error: L('请填写 Proton 邮箱密码', 'Enter your Proton mailbox password') }, 400);
        }
        try {
          const proxy = await proxyUrlById(data.proxyId ?? null);
          const login = await protonLogin({
            email: primaryEmail,
            password: secret,
            proxy,
            hvToken: protonHvToken,
            hvMethod: protonHvMethod,
            totp: protonTotp,
            sessionToken: protonSessionToken,
          });
          if (login.status === 'human_verification') {
            return c.json({ error: login.error, humanVerification: login.hv }, 428);
          }
          if (login.status === 'totp_required') {
            return c.json({ error: login.error, totpRequired: true }, 428);
          }
          secretEnc = encodeProtonSecret({
            password: secret,
            uid: login.uid,
            accessToken: login.accessToken,
            refreshToken: login.refreshToken,
            expiresAt: login.expiresAt,
          });
        } catch (err) {
          return c.json({ error: describeProtonError(err) }, 400);
        }
      }
      imapHost = imapHost || 'mail-api.proton.me';
      imapPort = imapPort || 443;
      imapSecure = true;
    } else {
      if (!imapHost) {
        return c.json({ error: L('请填写 IMAP 服务器', 'Enter the IMAP server') }, 400);
      }
      if (!secret) {
        return c.json({ error: L('请填写授权码 / 密码', 'Enter the authorization code / password') }, 400);
      }
      secretEnc = encryptSecret(secret);
    }

    const [row] = await db
      .insert(accounts)
      .values({
        ...data,
        email: primaryEmail,
        aliases: normalized.aliases,
        imapHost,
        imapPort,
        imapSecure,
        smtpHost,
        smtpPort,
        smtpSecure,
        authType,
        protocol,
        secretEnc,
      })
      .returning();
    if (row!.enabled) syncEngine.startAccount(row!.id);
    return c.json(publicAccount(row!), 201);
  })
  .patch('/accounts/:id', async (c) => {
    const id = Number(c.req.param('id'));
    const parsed = accountUpdate.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const existing = await db.query.accounts.findFirst({ where: eq(accounts.id, id) });
    if (!existing) return c.json({ error: 'not found' }, 404);
    const { secret, aliases, oauthClientId, oauthRefreshToken, protonHvToken, protonHvMethod, protonTotp, protonSessionId, protonSessionToken, ...data } = parsed.data;
    const patch: Partial<typeof accounts.$inferInsert> = { ...data };
    const effectiveEmail = (data.email ?? existing.email).toLowerCase();
    if (data.email) patch.email = effectiveEmail;
    if (aliases !== undefined) {
      const normalized = normalizeAliases(aliases, effectiveEmail);
      if (!normalized.ok) return c.json({ error: normalized.error }, 400);
      patch.aliases = normalized.aliases;
    } else if (data.email && existing.aliases.some((a) => a.email.toLowerCase() === effectiveEmail)) {
      patch.aliases = existing.aliases.filter((a) => a.email.toLowerCase() !== effectiveEmail);
    }
    const targetProtocol =
      data.protocol ??
      (data.provider === 'mailcom'
        ? 'mailcom_mobile'
        : data.provider === 'proton'
          ? 'proton'
          : existing.protocol);
    if (oauthClientId && oauthRefreshToken) {
      try {
        const resolved = await resolveDirectMicrosoftToken({
          clientId: oauthClientId,
          refreshToken: oauthRefreshToken,
          proxyId: data.proxyId !== undefined ? data.proxyId : existing.proxyId,
        });
        const prevOAuthPassword =
          existing.authType === 'oauth2' ? (await exportOAuthAccountParts(existing).catch(() => null))?.password || undefined : undefined;
        Object.assign(patch, {
          secretEnc: encodeDirectGraphSecret({
            clientId: oauthClientId,
            refreshToken: resolved.refreshToken,
            accessToken: resolved.accessToken,
            expiresAt: resolved.expiresAt,
            tenant: resolved.tenant,
            scope: resolved.scope,
            password: secret || prevOAuthPassword,
          }),
          authType: 'oauth2',
          protocol: resolved.protocol,
          imapHost: 'outlook.office365.com',
          imapPort: 993,
          imapSecure: true,
          smtpHost: 'smtp.office365.com',
          smtpPort: 587,
          smtpSecure: false,
        });
      } catch (err) {
        return c.json({ error: describeGraphError(err) }, 400);
      }
      clearOAuthTokenCache(id);
    } else if (targetProtocol === 'proton' && (protonSessionId || secret)) {
      const reused = protonSessionId ? consumePendingProtonSession(protonSessionId, effectiveEmail) : null;
      if (reused) {
        Object.assign(patch, {
          secretEnc: encodeProtonSecret({
            password: reused.password,
            uid: reused.uid,
            accessToken: reused.accessToken,
            refreshToken: reused.refreshToken,
            expiresAt: reused.expiresAt,
          }),
          authType: 'password',
          protocol: 'proton',
        });
      } else if (secret) {
        try {
          const proxy = await proxyUrlById(data.proxyId !== undefined ? data.proxyId : existing.proxyId);
          const login = await protonLogin({
            email: effectiveEmail,
            password: secret,
            proxy,
            hvToken: protonHvToken,
            hvMethod: protonHvMethod,
            totp: protonTotp,
            sessionToken: protonSessionToken,
          });
          if (login.status === 'human_verification') {
            return c.json({ error: login.error, humanVerification: login.hv }, 428);
          }
          if (login.status === 'totp_required') {
            return c.json({ error: login.error, totpRequired: true }, 428);
          }
          Object.assign(patch, {
            secretEnc: encodeProtonSecret({
              password: secret,
              uid: login.uid,
              accessToken: login.accessToken,
              refreshToken: login.refreshToken,
              expiresAt: login.expiresAt,
            }),
            authType: 'password',
            protocol: 'proton',
          });
        } catch (err) {
          return c.json({ error: describeProtonError(err) }, 400);
        }
      }
      clearProtonCache(id);
    } else if (secret) {
      if (targetProtocol === 'mailcom_mobile') {
        Object.assign(patch, { secretEnc: encodeMailcomSecret({ password: secret }), authType: 'password', protocol: 'mailcom_mobile' });
        clearMailcomTokenCache(id);
      } else {
        // 填了新密码就改回密码认证和 IMAP 收信（OAuth 账户重新授权走 /api/oauth）
        Object.assign(patch, { secretEnc: encryptSecret(secret), authType: 'password', protocol: 'imap' });
      }
    }
    const backfill =
      data.syncSinceDays !== undefined && existing.syncSinceDays !== 0 &&
      (data.syncSinceDays === 0 || data.syncSinceDays > existing.syncSinceDays);
    // 等正在运行的同步退出，避免它覆盖重置后的进度。
    if (backfill) await syncEngine.stopAccount(id);
    const row = await db.transaction(async (tx) => {
      const [updated] = await tx.update(accounts).set(patch).where(eq(accounts.id, id)).returning();
      // Graph / mail.com / Proton 的 lastUid 是本地 UID 分配计数器（nextUid），归零会让新导入的历史邮件撞上已有 UID，只能清 delta 游标。
      if (backfill) {
        const reset =
          updated!.protocol === 'graph' ||
          updated!.protocol === 'mailcom_mobile' ||
          updated!.protocol === 'proton' ||
          updated!.protocol === 'outlook_rest'
            ? { deltaLink: null }
            : { lastUid: 0, highestModseq: null, deltaLink: null };
        await tx.update(folders).set(reset).where(eq(folders.accountId, id));
      }
      return updated!;
    }).catch((err) => {
      if (backfill && existing.enabled) syncEngine.startAccount(id);
      throw err;
    });
    if (row.enabled) await syncEngine.restartAccount(id);
    else await syncEngine.stopAccount(id);
    return c.json(publicAccount(row));
  })
  // 签名单独保存：不需要重启同步
  .put('/accounts/:id/signature', async (c) => {
    const id = Number(c.req.param('id'));
    const parsed = z.object({ signatureHtml: z.string().max(2_000_000).nullable() }).safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const html = parsed.data.signatureHtml?.trim() || null;
    const [row] = await db.update(accounts).set({ signatureHtml: html }).where(eq(accounts.id, id)).returning();
    if (!row) return c.json({ error: 'not found' }, 404);
    return c.json(publicAccount(row));
  })
  .delete('/accounts/:id', async (c) => {
    const id = Number(c.req.param('id'));
    await syncEngine.stopAccount(id);
    clearMailcomTokenCache(id);
    clearOAuthTokenCache(id);
    clearProtonCache(id);
    await db.delete(accounts).where(eq(accounts.id, id));
    // 邮件记录随邮箱级联删除，原始邮件文件也一起删掉
    await removeAccountRaw(id).catch((err) => console.warn(`[raw] 删除邮箱 ${id} 的原始邮件失败`, err));
    return c.json({ ok: true });
  })
  .post('/accounts/sync', async (c) => {
    if (!config.syncEnabled) {
      return c.json({ error: L('同步已关闭（SYNC_ENABLED=false）', 'Sync is disabled (SYNC_ENABLED=false)') }, 409);
    }
    const { count } = await syncEngine.syncAll();
    return c.json({ ok: true, count });
  })
  .post('/accounts/:id/sync', (c) => {
    if (!config.syncEnabled) {
      return c.json({ error: L('同步已关闭（SYNC_ENABLED=false）', 'Sync is disabled (SYNC_ENABLED=false)') }, 409);
    }
    syncEngine.syncNow(Number(c.req.param('id')));
    return c.json({ ok: true });
  })
  // 一次开启该邮箱的全部文件夹
  .post('/accounts/:id/folders/enable-all', async (c) => {
    const id = Number(c.req.param('id'));
    const account = await db.query.accounts.findFirst({ where: eq(accounts.id, id), columns: { id: true } });
    if (!account) return c.json({ error: 'not found' }, 404);
    const rows = await db
      .update(folders)
      .set({ syncEnabled: true })
      .where(
        and(
          eq(folders.accountId, id),
          eq(folders.syncEnabled, false),
          sql`NOT ${isAggregate}`,
        ),
      )
      .returning({ id: folders.id });
    // Gmail 没有归档文件夹，已归档的邮件不在上面开启的文件夹里，单独开启
    const archived = await db
      .update(folders)
      .set({ syncArchived: true })
      .where(and(eq(folders.accountId, id), eq(folders.syncEnabled, false), eq(folders.syncArchived, false), isGmailAll))
      .returning({ id: folders.id });
    const enabled = rows.length + archived.length;
    if (enabled) syncEngine.syncNow(id);
    return c.json({ enabled });
  })
  .patch('/folders/:id', async (c) => {
    const id = Number(c.req.param('id'));
    const body = z
      .object({ syncEnabled: z.boolean().optional(), syncArchived: z.boolean().optional() })
      .refine((b) => b.syncEnabled !== undefined || b.syncArchived !== undefined, { error: () => L('参数错误', 'Invalid parameters') })
      .safeParse(await c.req.json().catch(() => ({})));
    if (!body.success) return c.json(badRequest(body.error), 400);
    const { syncEnabled, syncArchived } = body.data;
    if (syncArchived) {
      const folder = await db.query.folders.findFirst({ where: eq(folders.id, id), columns: { path: true, specialUse: true } });
      if (folder && !isGmailAllMail(folder)) return c.json({ error: L('只有 Gmail 的「所有邮件」可以只同步已归档的邮件', "Only Gmail's All Mail can sync archived mail alone") }, 400);
    }
    // 不返回整行：uidValidity / highestModseq 是 BigInt，JSON 序列化不了
    const [row] = await db
      .update(folders)
      .set({ syncEnabled, syncArchived })
      .where(eq(folders.id, id))
      .returning({ id: folders.id, accountId: folders.accountId, syncEnabled: folders.syncEnabled, syncArchived: folders.syncArchived });
    if (!row) return c.json({ error: 'not found' }, 404);
    if (syncEnabled || syncArchived) syncEngine.syncNow(row.accountId);
    return c.json(row);
  })

  .get('/proxies', async (c) => c.json(await listProxies()))
  .post('/proxies', async (c) => {
    const parsed = proxyInput.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const [row] = await db.insert(proxies).values(proxyValues(parsed.data)).returning();
    return c.json(publicProxy(row!), 201);
  })
  .patch('/proxies/:id', async (c) => {
    const id = Number(c.req.param('id'));
    const parsed = proxyInput.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json(badRequest(parsed.error), 400);
    const prev = await db.query.proxies.findFirst({ where: eq(proxies.id, id) });
    if (!prev) return c.json({ error: 'not found' }, 404);
    const [row] = await db.update(proxies).set(proxyValues(parsed.data, prev)).where(eq(proxies.id, id)).returning();
    // 用这个代理的邮箱换新地址重连
    for (const a of await accountsUsingProxy(id)) if (a.enabled) await syncEngine.restartAccount(a.id);
    return c.json(publicProxy(row!));
  })
  .delete('/proxies/:id', async (c) => {
    const id = Number(c.req.param('id'));
    const using = await accountsUsingProxy(id);
    // 外键 ON DELETE SET NULL：删掉后这些邮箱改为直连
    await db.delete(proxies).where(eq(proxies.id, id));
    for (const a of using) if (a.enabled) await syncEngine.restartAccount(a.id);
    return c.json({ ok: true });
  })
  // 测试已保存的代理（id）或表单里还没保存的配置；编辑时密码留空就用已保存的
  .post('/proxies/test', async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const target = typeof body.target === 'string' && body.target ? body.target : 'imap.gmail.com:993';
    const id = Number(body.id) || null;
    const prev = id ? await db.query.proxies.findFirst({ where: eq(proxies.id, id) }) : undefined;
    let url: string;
    if (body.host) {
      const parsed = proxyInput.safeParse(body);
      if (!parsed.success) return c.json({ ok: false, error: badRequest(parsed.error).error });
      url = proxyUrl(proxyValues(parsed.data, prev));
    } else if (prev) url = proxyUrl(prev);
    else return c.json({ ok: false, error: L('代理不存在', 'Proxy not found') });
    return c.json(await testProxy(url, target));
  })

  .get('/mcp-tools', async (c) => c.json(await toolCatalog()))
  .get('/api-keys', async (c) => {
    const rows = await db
      .select({
        id: apiKeys.id,
        name: apiKeys.name,
        prefix: apiKeys.prefix,
        scopes: apiKeys.scopes,
        accountIds: apiKeys.accountIds,
        lastUsedAt: apiKeys.lastUsedAt,
        createdAt: apiKeys.createdAt,
        copyable: sql<boolean>`${apiKeys.keyEnc} is not null`,
      })
      .from(apiKeys)
      .where(and(eq(apiKeys.userId, c.var.auth.userId), isNull(apiKeys.revokedAt)))
      .orderBy(desc(apiKeys.id));
    return c.json(rows);
  })
  // 列表不带密钥，复制时单独取
  .get('/api-keys/:id/secret', async (c) => {
    const [row] = await db
      .select({ keyEnc: apiKeys.keyEnc })
      .from(apiKeys)
      .where(and(eq(apiKeys.id, Number(c.req.param('id'))), eq(apiKeys.userId, c.var.auth.userId), isNull(apiKeys.revokedAt)));
    if (!row) return c.json({ error: L('密钥不存在', 'Key not found') }, 404);
    if (!row.keyEnc)
      return c.json({ error: L('创建时没有保存完整密钥，需要重新创建', 'The full key was not saved when it was created; create a new one') }, 404);
    return c.json({ key: decryptSecret(row.keyEnc) });
  })
  .post('/api-keys', async (c) => {
    const body = z
      .object({
        name: z.string().trim().min(1).max(100),
        // read 总是包含；organize 整理邮件，draft 写草稿并提交审批，send 免审批直接发送，automation 管理自动化规则
        scopes: z.array(z.enum(API_SCOPES)).default(['read']),
        accountIds: z.array(z.number().int()).nullish(),
      })
      .safeParse(await c.req.json().catch(() => ({})));
    if (!body.success) return c.json(badRequest(body.error), 400);
    const key = generateApiKey();
    const [row] = await db
      .insert(apiKeys)
      .values({
        userId: c.var.auth.userId,
        name: body.data.name,
        prefix: key.slice(0, 10),
        keyHash: sha256(key),
        keyEnc: encryptSecret(key),
        scopes: [...new Set(['read', ...body.data.scopes])],
        accountIds: body.data.accountIds?.length ? body.data.accountIds : null,
      })
      .returning();
    return c.json({ id: row!.id, name: row!.name, key }, 201);
  })
  // 轮转：名称、权限和账户范围不变，换一个新密钥，旧的立即失效
  .post('/api-keys/:id/rotate', async (c) => {
    const key = generateApiKey();
    const [row] = await db
      .update(apiKeys)
      .set({ prefix: key.slice(0, 10), keyHash: sha256(key), keyEnc: encryptSecret(key), lastUsedAt: null })
      .where(and(eq(apiKeys.id, Number(c.req.param('id'))), eq(apiKeys.userId, c.var.auth.userId), isNull(apiKeys.revokedAt)))
      .returning();
    if (!row) return c.json({ error: L('密钥不存在', 'Key not found') }, 404);
    return c.json({ id: row.id, name: row.name, key });
  })
  .delete('/api-keys/:id', async (c) => {
    await db
      .update(apiKeys)
      .set({ revokedAt: new Date(), keyEnc: null })
      .where(and(eq(apiKeys.id, Number(c.req.param('id'))), eq(apiKeys.userId, c.var.auth.userId)));
    return c.json({ ok: true });
  });
