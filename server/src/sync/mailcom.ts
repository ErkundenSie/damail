import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { accounts, type Account } from '../db/schema.js';
import { decryptSecret, encryptSecret } from '../lib/crypto.js';
import {
  buildRfc822Message,
  encodeMimeHeaderWord,
  extractPassthroughHeadersFromMap,
  type MimeAttachmentPart,
} from '../lib/mime-build.js';
import { L } from '../i18n/index.js';
import { fetchVia, proxyUrlById } from '../services/proxy.js';

const CLIENT_ID = 'mailcom_mailapp_android';
const REDIRECT_URI = 'com.mail.androidmail.redirect://authorization_code_grant';
const AUTH_AUTHORIZE_URL = 'https://oauth2.mail.com/authorize';
const AUTH_LOGIN_URL = 'https://login.mail.com/login';
const AUTH_ERROR_URL = 'https://auth.mail.com/login/error';
const AUTH_X_REQUESTED_WITH = 'com.mail.mobile.android.mail';

const FOLDERS_ACCEPT = 'application/vnd.ui.trinity.folders-v5+json';
const MESSAGES_ACCEPT = 'application/vnd.ui.trinity.messages+json';
const MESSAGE_DETAIL_ACCEPT = 'application/vnd.ui.trinity.message+json';
const MESSAGE_HEADERS_ACCEPT = 'application/vnd.ui.trinity.message-headers+json';
const SUBMISSION_CONTENT_TYPE = 'application/vnd.ui.trinity.minimalmailmessage+json';
const SUBMISSION_ACCEPT = 'text/event-stream';
const BATCH_UPDATE_CONTENT_TYPE = 'application/vnd.ui.trinity.message.batchupdate-v2+json';
const BATCH_UPDATE_ACCEPT = 'application/vnd.ui.trinity.message.batchupdate.result-v2+json';
const BODY_ACCEPT = 'text/plain';
const HTML_BODY_ACCEPTS = [
  'text/vnd.ui.insecure-v3+html; removeCharsetMetaInfo=true',
  'text/vnd.ui.insecure+html; removeCharsetMetaInfo=true',
] as const;

const TIMEOUT_MS = 30_000;
const EXPIRY_SKEW_MS = 60_000;

export class MailcomError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly authFailed = false,
  ) {
    super(message);
    this.name = 'MailcomError';
  }
}

export type MailcomStoredSecret = {
  password?: string;
  refreshToken?: string;
  accessToken?: string;
  expiresAt?: number;
};

export type MailcomLoginResult = {
  refreshToken: string;
  accessToken?: string;
  expiresAt?: number;
  scope?: string;
};

export type MailcomFolderItem = {
  remoteId: string;
  path: string;
  name: string;
  specialUse: string | null;
  totalCount: number;
};

export type MailcomAttachmentMeta = {
  attachmentId: string;
  attachmentURI?: string;
  filename: string;
  contentType: string;
  estimatedSize: number;
  inline: boolean;
  contentId?: string | null;
};

export type MailcomMessageItem = {
  remoteId: string;
  messageId: string | null;
  subject: string;
  from: string | null;
  to: string | null;
  cc: string | null;
  receivedAt: Date | null;
  seen: boolean;
  flagged: boolean;
  answered: boolean;
  snippet: string | null;
  hasAttachments?: boolean;
  attachments?: MailcomAttachmentMeta[];
};

export function decodeMailcomSecret(secretEnc: string): MailcomStoredSecret {
  const raw = decryptSecret(secretEnc);
  if (raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw) as MailcomStoredSecret;
      if (parsed && typeof parsed === 'object') return parsed;
    } catch {
      // fall back to treating raw string as password
    }
  }
  return { password: raw };
}

export function encodeMailcomSecret(secret: MailcomStoredSecret): string {
  return encryptSecret(JSON.stringify(secret));
}

// ---- Lightweight Cookie Jar for OAuth2/PKCE login redirects ----

type CookieEntry = { name: string; value: string; domain: string; hostOnly: boolean; path: string };

type HeadersLike = { get(name: string): string | null; getSetCookie?: () => string[] };

class SimpleCookieJar {
  private cookies: CookieEntry[] = [];

  capture(urlStr: string, headers: HeadersLike) {
    const u = new URL(urlStr);
    const list: string[] =
      typeof headers.getSetCookie === 'function'
        ? headers.getSetCookie()
        : headers.get('set-cookie')
          ? [headers.get('set-cookie')!]
          : [];
    for (const raw of list) {
      const parts = raw.split(';').map((s) => s.trim());
      const first = parts[0];
      if (!first) continue;
      const eqIdx = first.indexOf('=');
      if (eqIdx <= 0) continue;
      const name = first.slice(0, eqIdx).trim();
      const value = first.slice(eqIdx + 1).trim();
      let domain = u.hostname.toLowerCase();
      let hostOnly = true;
      let path = '/';
      let expired = false;
      for (const attr of parts.slice(1)) {
        const idx = attr.indexOf('=');
        const k = (idx >= 0 ? attr.slice(0, idx) : attr).trim().toLowerCase();
        const v = idx >= 0 ? attr.slice(idx + 1).trim() : '';
        if (k === 'domain' && v) {
          domain = v.replace(/^\./, '').toLowerCase();
          hostOnly = false;
        } else if (k === 'path' && v) {
          path = v;
        } else if (k === 'max-age' && Number(v) <= 0) {
          expired = true;
        }
      }
      this.cookies = this.cookies.filter((c) => !(c.name === name && c.domain === domain && c.path === path));
      if (!expired && value !== '') {
        this.cookies.push({ name, value, domain, hostOnly, path });
      }
    }
  }

  headerFor(urlStr: string): string | undefined {
    const u = new URL(urlStr);
    const host = u.hostname.toLowerCase();
    const pathname = u.pathname || '/';
    const matched = this.cookies.filter((c) => {
      const domainOk = c.hostOnly ? host === c.domain : host === c.domain || host.endsWith(`.${c.domain}`);
      const pathOk = pathname === c.path || pathname.startsWith(c.path.endsWith('/') ? c.path : `${c.path}/`) || c.path === '/';
      return domainOk && pathOk;
    });
    if (!matched.length) return undefined;
    return matched.map((c) => `${c.name}=${c.value}`).join('; ');
  }
}

function webHeaders(cookie?: string): Record<string, string> {
  return {
    'user-agent': config.mailcomMobile.authUserAgent,
    'x-requested-with': AUTH_X_REQUESTED_WITH,
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    ...(cookie ? { cookie } : {}),
  };
}

function tokenHeaders(useAuthHeader: boolean): Record<string, string> {
  const headers: Record<string, string> = {
    'user-agent': config.mailcomMobile.userAgent,
    'x-ui-app': config.mailcomMobile.xUiApp,
    'x-ui-ua-id': randomUUID(),
    'content-type': 'application/x-www-form-urlencoded;charset="UTF-8"',
  };
  const auth = useAuthHeader
    ? config.mailcomMobile.authOauthAuthorization || config.mailcomMobile.oauthAuthorization
    : config.mailcomMobile.oauthAuthorization;
  if (auth) headers.authorization = auth;
  return headers;
}

function apiHeaders(accept: string, accessToken: string, contentType?: string): Record<string, string> {
  return {
    accept,
    'accept-charset': 'utf-8',
    authorization: `Bearer ${accessToken}`,
    'user-agent': config.mailcomMobile.userAgent,
    'x-ui-app': config.mailcomMobile.xUiApp,
    ...(contentType ? { 'content-type': contentType } : {}),
  };
}

function statisticsStub(): string {
  const payload = `{'client': 'mail-master', 'ts': '${randomBytes(4).toString('hex')}'}`;
  return Buffer.from(payload, 'utf8').toString('base64url');
}

/** 模拟 mail.com Android WebView OAuth2/PKCE 密码登录，换取 refresh_token */
export async function mailcomLogin(email: string, password: string, proxy?: string): Promise<MailcomLoginResult> {
  const cleanEmail = email.trim();
  if (!cleanEmail || !password) {
    throw new MailcomError(L('mail.com 登录需要邮箱地址和密码', 'mail.com sign-in requires email and password'), undefined, true);
  }

  const verifier = randomBytes(64).toString('base64url');
  const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  const state = randomBytes(64).toString('base64url');
  const jar = new SimpleCookieJar();

  // 1. GET /authorize
  const authorizeParams = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    state,
    code_challenge: challenge,
    login_hint: cleanEmail,
    code_challenge_method: 'S256',
  });
  const authorizeUrl = `${AUTH_AUTHORIZE_URL}?${authorizeParams}`;
  const first = await fetchVia(proxy, authorizeUrl, {
    method: 'GET',
    headers: webHeaders(),
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  jar.capture(authorizeUrl, first.headers);
  const firstLoc = first.headers.get('location');
  if ((first.status !== 302 && first.status !== 303) || !firstLoc) {
    throw new MailcomError(L(`mail.com 授权入口未返回重定向（HTTP ${first.status}）`, `mail.com authorize did not redirect (HTTP ${first.status})`), first.status);
  }

  const loginContextUrl = new URL(firstLoc, authorizeUrl).toString();
  const authcodeContext = new URL(loginContextUrl).searchParams.get('authcode-context');
  if (!authcodeContext) {
    throw new MailcomError(L('mail.com 授权响应缺少 authcode-context', 'mail.com authorize response missed authcode-context'), first.status);
  }

  // 2. GET login context to establish cookies
  const contextResp = await fetchVia(proxy, loginContextUrl, {
    method: 'GET',
    headers: webHeaders(jar.headerFor(loginContextUrl)),
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  jar.capture(loginContextUrl, contextResp.headers);
  if (contextResp.status >= 400) {
    throw new MailcomError(L(`mail.com 登录上下文请求失败（HTTP ${contextResp.status}）`, `mail.com login context request failed (HTTP ${contextResp.status})`), contextResp.status);
  }

  // 3. POST login.mail.com/login
  const loginForm = new URLSearchParams({
    username: cleanEmail,
    password,
    service: 'oauth2',
    successURL: `https://oauth2.mail.com/authcode?authcode-context=${encodeURIComponent(authcodeContext)}`,
    loginFailedURL:
      `https://auth.mail.com/loginapp/oauth2?status=login_failed` +
      `&login_hint=${encodeURIComponent(cleanEmail)}` +
      `&authcode-context=${encodeURIComponent(authcodeContext)}`,
    loginErrorURL: AUTH_ERROR_URL,
    statistics: statisticsStub(),
  });
  const loginResp = await fetchVia(proxy, AUTH_LOGIN_URL, {
    method: 'POST',
    headers: {
      ...webHeaders(jar.headerFor(AUTH_LOGIN_URL)),
      'content-type': 'application/x-www-form-urlencoded',
      origin: 'null',
    },
    body: loginForm,
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  jar.capture(AUTH_LOGIN_URL, loginResp.headers);
  const loginLoc = loginResp.headers.get('location');
  if ((loginResp.status !== 302 && loginResp.status !== 303) || !loginLoc) {
    throw new MailcomError(L(`mail.com 登录未返回重定向（HTTP ${loginResp.status}）`, `mail.com login did not redirect (HTTP ${loginResp.status})`), loginResp.status, true);
  }

  // 4. Follow authcode redirects until app redirect URI
  let current = new URL(loginLoc, AUTH_LOGIN_URL).toString();
  let code: string | null = null;
  let returnedState: string | null = null;
  for (let hop = 0; hop < 6; hop++) {
    if (current.includes('status=login_failed')) {
      throw new MailcomError(L('mail.com 邮箱或密码错误，请检查后重试', 'Invalid mail.com email or password'), 401, true);
    }
    if (current.startsWith(AUTH_ERROR_URL)) {
      throw new MailcomError(L('mail.com 拒绝本次登录（可能触发风控或验证码，可尝试切换代理）', 'mail.com rejected sign-in (possible anti-bot/captcha; try a proxy)'), 403, true);
    }
    if (current.startsWith(REDIRECT_URI) || current.startsWith('com.mail.androidmail.redirect:')) {
      const parsed = new URL(current);
      code = parsed.searchParams.get('code');
      returnedState = parsed.searchParams.get('state');
      break;
    }
    const resp = await fetchVia(proxy, current, {
      method: 'GET',
      headers: webHeaders(jar.headerFor(current)),
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    jar.capture(current, resp.headers);
    const nextLoc = resp.headers.get('location');
    if ((resp.status !== 302 && resp.status !== 303) || !nextLoc) {
      throw new MailcomError(L(`mail.com 授权跳转失败（HTTP ${resp.status}）`, `mail.com authcode redirect failed (HTTP ${resp.status})`), resp.status, true);
    }
    current = new URL(nextLoc, current).toString();
  }

  if (!code || !returnedState) {
    throw new MailcomError(L('mail.com 登录未获得授权码（账号可能需要网页端验证）', 'mail.com login did not yield an authorization code'), undefined, true);
  }
  if (returnedState !== state) {
    throw new MailcomError(L('mail.com OAuth state 校验失败', 'mail.com OAuth state mismatch'), undefined, true);
  }

  // 5. Exchange code for refresh_token
  const tokenResp = await fetchVia(proxy, config.mailcomMobile.tokenUrl, {
    method: 'POST',
    headers: tokenHeaders(true),
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (tokenResp.status !== 200) {
    throw new MailcomError(
      L(
        `mail.com 换取令牌失败（HTTP ${tokenResp.status}），请确认已配置 MAILCOM_MOBILE_OAUTH_AUTHORIZATION`,
        `mail.com token exchange failed (HTTP ${tokenResp.status}); verify MAILCOM_MOBILE_OAUTH_AUTHORIZATION`,
      ),
      tokenResp.status,
      tokenResp.status === 400 || tokenResp.status === 401,
    );
  }
  const data = (await tokenResp.json().catch(() => null)) as Record<string, unknown> | null;
  const refreshToken = typeof data?.refresh_token === 'string' ? data.refresh_token : '';
  if (!refreshToken) {
    throw new MailcomError(L('mail.com 令牌响应缺少 refresh_token', 'mail.com token response missed refresh_token'), tokenResp.status, true);
  }
  const accessToken = typeof data?.access_token === 'string' ? data.access_token : undefined;
  const expiresIn = Number(data?.expires_in);
  return {
    refreshToken,
    accessToken,
    expiresAt: Number.isFinite(expiresIn) && expiresIn > 0 ? Date.now() + expiresIn * 1000 : undefined,
    scope: typeof data?.scope === 'string' ? data.scope : undefined,
  };
}

/** 使用 refresh_token 换取短期 mailbox_user_full_access access_token */
export async function mailcomRefreshAccessToken(refreshToken: string, proxy?: string): Promise<{ accessToken: string; expiresAt?: number }> {
  const res = await fetchVia(proxy, config.mailcomMobile.tokenUrl, {
    method: 'POST',
    headers: tokenHeaders(false),
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      scope: config.mailcomMobile.scope,
    }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (res.status !== 200) {
    throw new MailcomError(
      L(`mail.com 刷新令牌失败（HTTP ${res.status}）`, `mail.com OAuth token refresh failed (HTTP ${res.status})`),
      res.status,
      res.status === 400 || res.status === 401,
    );
  }
  const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  const accessToken = typeof data?.access_token === 'string' ? data.access_token : '';
  if (!accessToken) {
    throw new MailcomError(L('mail.com 刷新令牌响应缺少 access_token', 'mail.com OAuth response missed access_token'), res.status, true);
  }
  const expiresIn = Number(data?.expires_in);
  return {
    accessToken,
    expiresAt: Number.isFinite(expiresIn) && expiresIn > 0 ? Date.now() + expiresIn * 1000 : undefined,
  };
}

// ---- Per-account access token cache & credential management ----

const tokenCache = new Map<number, { token: string; expiresAt: number }>();
const refreshing = new Map<number, Promise<string>>();

export function clearMailcomTokenCache(accountId: number) {
  tokenCache.delete(accountId);
  refreshing.delete(accountId);
}

async function resolveAccountToken(account: Account, forceRefresh = false, forceRelogin = false): Promise<string> {
  if (!forceRefresh && !forceRelogin) {
    const cached = tokenCache.get(account.id);
    if (cached && cached.expiresAt - Date.now() > EXPIRY_SKEW_MS) return cached.token;
  }
  const existing = refreshing.get(account.id);
  if (existing && !forceRelogin) return existing;

  const task = (async () => {
    const latest = (await db.query.accounts.findFirst({ where: eq(accounts.id, account.id) })) ?? account;
    const stored = decodeMailcomSecret(latest.secretEnc);
    const proxy = await proxyUrlById(latest.proxyId);

    // 1. Check persisted accessToken
    if (!forceRefresh && !forceRelogin && stored.accessToken && stored.expiresAt && stored.expiresAt - Date.now() > EXPIRY_SKEW_MS) {
      tokenCache.set(latest.id, { token: stored.accessToken, expiresAt: stored.expiresAt });
      return stored.accessToken;
    }

    // 2. Try refresh_token
    if (!forceRelogin && stored.refreshToken) {
      try {
        const refreshed = await mailcomRefreshAccessToken(stored.refreshToken, proxy);
        const expiresAt = refreshed.expiresAt ?? Date.now() + 10 * 60_000;
        const next: MailcomStoredSecret = { ...stored, accessToken: refreshed.accessToken, expiresAt };
        await db.update(accounts).set({ secretEnc: encodeMailcomSecret(next) }).where(eq(accounts.id, latest.id));
        tokenCache.set(latest.id, { token: refreshed.accessToken, expiresAt });
        return refreshed.accessToken;
      } catch (err) {
        // Fall through to password re-login when refresh token fails and password is available
        if (!stored.password) throw err;
      }
    }

    // 3. Login with email + password to obtain fresh refresh_token, then exchange for mailbox scope access_token
    if (!stored.password) {
      throw new MailcomError(L('mail.com 缺少密码或刷新令牌，请重新填写密码', 'mail.com credentials missing password/refresh token'), 401, true);
    }
    const login = await mailcomLogin(latest.email, stored.password, proxy);
    const refreshed = await mailcomRefreshAccessToken(login.refreshToken, proxy);
    const expiresAt = refreshed.expiresAt ?? Date.now() + 10 * 60_000;
    const next: MailcomStoredSecret = {
      password: stored.password,
      refreshToken: login.refreshToken,
      accessToken: refreshed.accessToken,
      expiresAt,
    };
    await db.update(accounts).set({ secretEnc: encodeMailcomSecret(next) }).where(eq(accounts.id, latest.id));
    tokenCache.set(latest.id, { token: refreshed.accessToken, expiresAt });
    return refreshed.accessToken;
  })().finally(() => {
    if (refreshing.get(account.id) === task) refreshing.delete(account.id);
  });

  refreshing.set(account.id, task);
  return task;
}

function buildApiUrl(path: string, params?: Record<string, string>): string {
  const base = config.mailcomMobile.apiBaseUrl.replace(/\/+$/, '');
  const suffix = path.startsWith('/') ? path : `/${path}`;
  const url = new URL(`${base}${suffix}`);
  if (params) {
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  }
  return url.toString();
}

async function rawRequest(
  accessToken: string,
  path: string,
  accept: string,
  params?: Record<string, string>,
  proxy?: string,
  opts?: { method?: string; contentType?: string; body?: string; timeoutMs?: number },
) {
  return fetchVia(proxy, buildApiUrl(path, params), {
    method: opts?.method ?? 'GET',
    headers: apiHeaders(accept, accessToken, opts?.contentType),
    ...(opts?.body !== undefined ? { body: opts.body } : {}),
    signal: AbortSignal.timeout(opts?.timeoutMs ?? TIMEOUT_MS),
  });
}

const MAX_TRANSIENT_RETRIES = 3;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function accountRequest(
  account: Account,
  path: string,
  accept: string,
  params?: Record<string, string>,
  opts?: { method?: string; contentType?: string; body?: string; timeoutMs?: number },
) {
  const proxy = await proxyUrlById(account.proxyId);
  const isSend = (opts?.method ?? 'GET').toUpperCase() === 'POST' && /^\/?Mailsubmission\b/i.test(path);

  for (let attempt = 0; ; attempt++) {
    let token = await resolveAccountToken(account, false, false);
    let res = await rawRequest(token, path, accept, params, proxy, opts);

    if (res.status === 401) {
      tokenCache.delete(account.id);
      token = await resolveAccountToken(account, true, false);
      res = await rawRequest(token, path, accept, params, proxy, opts);
      if (res.status === 401) {
        tokenCache.delete(account.id);
        token = await resolveAccountToken(account, true, true);
        res = await rawRequest(token, path, accept, params, proxy, opts);
      }
    }

    const retryable = isSend ? res.status === 429 : [429, 502, 503, 504].includes(res.status);
    if (retryable && attempt < MAX_TRANSIENT_RETRIES) {
      await res.arrayBuffer().catch(() => {});
      await sleep(Math.min(Number(res.headers.get('retry-after')) || 2 ** attempt * 3, 60) * 1000);
      continue;
    }

    if (res.status === 401) {
      throw new MailcomError(L('mail.com 访问令牌失效（HTTP 401）', 'mail.com access token rejected (HTTP 401)'), 401, true);
    }
    if (res.status === 403) {
      throw new MailcomError(L('mail.com 拒绝访问（HTTP 403）', 'mail.com API returned HTTP 403'), 403);
    }
    if (res.status >= 400) {
      throw new MailcomError(L(`mail.com 接口请求失败（HTTP ${res.status}）`, `mail.com API request failed (HTTP ${res.status})`), res.status);
    }
    return res;
  }
}

// ---- Folder / Message Parsing ----

function mapSpecialUse(names: string[]): string | null {
  const lowered = names.map((n) => n.trim().toLowerCase()).filter(Boolean);
  for (const n of lowered) {
    if (n === 'inbox' || n === '收件箱') return '\\Inbox';
    if (n === 'spam' || n === 'junk' || n === 'junk email' || n === '垃圾箱' || n === '垃圾邮件') return '\\Junk';
    if (n === 'sent' || n === 'sent items' || n === '已发送') return '\\Sent';
    if (n === 'drafts' || n === 'draft' || n === '草稿' || n === '草稿箱') return '\\Drafts';
    if (n === 'trash' || n === 'deleted' || n === 'deleted items' || n === '已删除') return '\\Trash';
    if (n === 'archive' || n === '归档') return '\\Archive';
  }
  return null;
}

function walkFolders(items: unknown, prefix = ''): MailcomFolderItem[] {
  if (!Array.isArray(items)) return [];
  const out: MailcomFolderItem[] = [];
  for (const raw of items) {
    if (!raw || typeof raw !== 'object') continue;
    const item = raw as Record<string, unknown>;
    const attr = item.attribute && typeof item.attribute === 'object' ? (item.attribute as Record<string, unknown>) : {};
    const quota = item.quota && typeof item.quota === 'object' ? (item.quota as Record<string, unknown>) : {};
    const remoteIdVal = item.folderIdentifier ?? item.id ?? item.folderId ?? item.identifier;
    const remoteId = remoteIdVal ? String(remoteIdVal) : '';
    const displayName = String(
      item.displayName ?? item.name ?? item.folderName ?? attr.folderName ?? remoteId ?? 'Folder',
    );
    const path = prefix ? `${prefix}/${displayName}` : displayName;
    const candidateNames = [
      item.name,
      item.displayName,
      item.folderName,
      item.systemName,
      item.type,
      attr.folderName,
      attr.folderFullname,
      attr.folderType,
    ]
      .filter((v): v is string => typeof v === 'string' && v.length > 0);
    const countVal = Number(quota.totalMessages ?? item.totalCount ?? item.messageCount ?? attr.messageCount ?? attr.totalCount ?? 0);
    if (remoteId) {
      out.push({
        remoteId,
        path,
        name: displayName,
        specialUse: mapSpecialUse(candidateNames),
        totalCount: Number.isFinite(countVal) && countVal >= 0 ? countVal : 0,
      });
    }
    if (Array.isArray(item.folders)) {
      out.push(...walkFolders(item.folders, path));
    }
  }
  return out;
}

function parseMillis(value: unknown): Date | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value > 10_000_000_000 ? value : value * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  if (typeof value === 'string' && value.trim()) {
    const num = Number(value);
    if (Number.isFinite(num) && /^\d+(\.\d+)?$/.test(value.trim())) return parseMillis(num);
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

function formatAddressValue(value: unknown): string | null {
  if (!value) return null;
  if (typeof value === 'string') return value.trim() || null;
  if (Array.isArray(value)) {
    const list = value.map(formatAddressValue).filter((v): v is string => Boolean(v));
    return list.length ? list.join(', ') : null;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const email = obj.email ?? obj.address ?? obj.mail;
    const name = obj.name ?? obj.displayName;
    if (typeof email === 'string' && email.trim()) {
      if (typeof name === 'string' && name.trim()) {
        const cleanName = name.trim().replace(/[\r\n"]/g, '');
        return `"${cleanName}" <${email.trim()}>`;
      }
      return email.trim();
    }
  }
  return null;
}

export async function mailcomListFolders(account: Account): Promise<MailcomFolderItem[]> {
  const res = await accountRequest(account, '/folders', FOLDERS_ACCEPT, { absoluteURI: 'false' });
  const data = (await res.json()) as { folders?: unknown };
  return walkFolders(data?.folders);
}

function parseMailcomAttachments(raw: unknown): MailcomAttachmentMeta[] {
  const container = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : null;
  const arr = Array.isArray(raw)
    ? raw
    : Array.isArray(container?.attachment)
      ? (container!.attachment as unknown[])
      : Array.isArray(container?.attachments)
        ? (container!.attachments as unknown[])
        : [];
  const out: MailcomAttachmentMeta[] = [];
  for (const entry of arr) {
    if (!entry || typeof entry !== 'object') continue;
    const obj = entry as Record<string, unknown>;
    const uri = typeof obj.attachmentURI === 'string' ? obj.attachmentURI.trim() : '';
    const idFromUri = uri ? uri.slice(uri.lastIndexOf('/') + 1) : '';
    const attachmentId = String(obj.attachmentIdentifier ?? obj.attachmentId ?? obj.id ?? idFromUri ?? '').trim();
    if (!attachmentId && !uri) continue;
    out.push({
      attachmentId: attachmentId || idFromUri,
      ...(uri ? { attachmentURI: uri } : {}),
      filename: typeof obj.filename === 'string' && obj.filename.trim() ? obj.filename.trim() : 'attachment',
      contentType: typeof obj.contentType === 'string' && obj.contentType.trim() ? obj.contentType.trim() : 'application/octet-stream',
      estimatedSize: Number.isFinite(Number(obj.estimatedSize ?? obj.size)) ? Number(obj.estimatedSize ?? obj.size) : 0,
      inline: Boolean(obj.inline),
      contentId: typeof obj.contentId === 'string' && obj.contentId.trim() ? obj.contentId.trim() : null,
    });
  }
  return out;
}

export async function mailcomListMessages(account: Account, folderId: string, amount = 50): Promise<MailcomMessageItem[]> {
  const res = await accountRequest(account, `/Folder/${encodeURIComponent(folderId)}/Mail`, MESSAGES_ACCEPT, {
    absoluteURI: 'false',
    orderBy: 'INTERNALDATE desc',
    tagsShowAll: 'true',
    amount: String(Math.max(1, amount)),
  });
  const data = (await res.json()) as { mail?: unknown };
  const rows = Array.isArray(data?.mail) ? data.mail : [];
  const items: MailcomMessageItem[] = [];
  for (const raw of rows) {
    if (!raw || typeof raw !== 'object') continue;
    const row = raw as Record<string, unknown>;
    const attr = row.attribute && typeof row.attribute === 'object' ? (row.attribute as Record<string, unknown>) : {};
    const header = row.mailHeader && typeof row.mailHeader === 'object' ? (row.mailHeader as Record<string, unknown>) : {};
    const rawId = String(attr.mailIdentifier ?? row.id ?? row.mailId ?? row.identifier ?? row.mailURI ?? '');
    if (!rawId) continue;
    const remoteId = rawId.startsWith('../../Mail/') ? rawId.slice(rawId.lastIndexOf('/') + 1) : rawId;
    const subjectVal = header.subject ?? row.subject ?? '';
    const snippetVal = row.snippet ?? row.preview ?? row.textPreview ?? row.shortText ?? null;
    const attachments = parseMailcomAttachments(row.attachments);
    items.push({
      remoteId,
      messageId: typeof header.messageId === 'string' && header.messageId.trim() ? header.messageId.trim() : null,
      subject: typeof subjectVal === 'string' ? subjectVal : String(subjectVal ?? ''),
      from: formatAddressValue(header.from ?? header.sender ?? row.from),
      to: formatAddressValue(header.to ?? row.to),
      cc: formatAddressValue(header.cc ?? row.cc),
      receivedAt: parseMillis(header.date ?? attr.internalDate ?? row.date),
      seen: Boolean(attr.read),
      flagged: Boolean(attr.flagged ?? attr.starred),
      answered: Boolean(attr.replied),
      snippet: snippetVal != null ? String(snippetVal) : null,
      hasAttachments: Boolean(attr.hasDownloadableAttachments) || attachments.length > 0,
      ...(attachments.length ? { attachments } : {}),
    });
  }
  return items;
}

function resolveMailcomAttachmentPath(mailId: string, att: MailcomAttachmentMeta): string {
  if (att.attachmentURI) {
    const idx = att.attachmentURI.indexOf('/Mail/');
    if (idx >= 0) return att.attachmentURI.slice(idx);
    if (att.attachmentURI.includes('/Attachment/')) {
      return `/Mail/${att.attachmentURI.replace(/^(\.\.\/)+/, '').replace(/^\/+/, '')}`;
    }
  }
  return `/Mail/${encodeURIComponent(mailId)}/Attachment/${encodeURIComponent(att.attachmentId)}`;
}

/** 下载 mail.com 邮件附件（跳过超出上限的大附件，单附件失败不阻塞正文入库） */
export async function mailcomDownloadAttachments(
  account: Account,
  mailId: string,
  metas?: MailcomAttachmentMeta[],
): Promise<MimeAttachmentPart[]> {
  let list = metas ?? [];
  if (!list.length) {
    try {
      const detailRes = await accountRequest(account, `/Mail/${encodeURIComponent(mailId)}`, MESSAGE_DETAIL_ACCEPT, { absoluteURI: 'false' });
      const detail = (await detailRes.json()) as { attachments?: unknown };
      list = parseMailcomAttachments(detail?.attachments);
    } catch {
      return [];
    }
  }
  if (!list.length) return [];

  const maxPerAtt = config.maxAttachmentBytes;
  const maxTotal = Math.max(config.maxMessageBytes, maxPerAtt);
  let totalBytes = 0;
  const out: MimeAttachmentPart[] = [];

  for (const att of list) {
    if (att.estimatedSize > 0 && (att.estimatedSize > maxPerAtt || totalBytes + att.estimatedSize > maxTotal)) continue;
    try {
      const path = resolveMailcomAttachmentPath(mailId, att);
      const res = await accountRequest(account, path, '*/*', undefined, { timeoutMs: 60_000 });
      const buf = Buffer.from(await res.arrayBuffer());
      if (!buf.length || buf.length > maxPerAtt || totalBytes + buf.length > maxTotal) continue;
      totalBytes += buf.length;
      out.push({
        filename: att.filename,
        contentType: att.contentType || res.headers.get('content-type') || 'application/octet-stream',
        content: buf,
        contentId: att.contentId,
        inline: att.inline,
      });
    } catch (err) {
      if (err instanceof MailcomError && err.status === 401) throw err;
      console.warn(`[mailcom:${account.id}] 下载附件 ${att.filename} 失败：`, (err as Error).message);
    }
  }
  return out;
}

export async function mailcomGetBody(account: Account, mailId: string): Promise<{ body: string; isHtml: boolean }> {
  const path = `/Mail/${encodeURIComponent(mailId)}/Body`;
  for (const accept of HTML_BODY_ACCEPTS) {
    try {
      const res = await accountRequest(account, path, accept, { absoluteURI: 'false' });
      return { body: await res.text(), isHtml: true };
    } catch (err) {
      if (err instanceof MailcomError && err.status === 401) throw err;
      continue;
    }
  }
  const res = await accountRequest(account, path, BODY_ACCEPT, { absoluteURI: 'false' });
  const text = await res.text();
  return { body: text, isHtml: looksLikeHtml(text) };
}

/** 拉取 mail.com 原始邮件头中的安全/线索/退订字段（如 Authentication-Results、Reply-To、List-Unsubscribe） */
export async function mailcomGetHeaders(account: Account, mailId: string): Promise<string[]> {
  try {
    const res = await accountRequest(account, `/Mail/${encodeURIComponent(mailId)}/Header`, MESSAGE_HEADERS_ACCEPT);
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    return extractPassthroughHeadersFromMap(data);
  } catch (err) {
    if (err instanceof MailcomError && err.status === 401) throw err;
    return [];
  }
}

function looksLikeRfcMessage(value: string): boolean {
  const head = value.slice(0, 4096);
  const lowered = head.toLowerCase();
  return (
    (head.includes('\r\n\r\n') || head.includes('\n\n')) &&
    ['from:', 'subject:', 'date:', 'content-type:'].some((prefix) => lowered.startsWith(prefix) || lowered.includes(`\n${prefix}`))
  );
}

function looksLikeHtml(value: string): boolean {
  const sample = value.slice(0, 2048).toLowerCase();
  return ['<!doctype html', '<html', '<body', '<div', '<p', '<br', '<table', '<span', '<a '].some((token) => sample.includes(token));
}

/** 将 mail.com 移动端接口返回的元数据、正文与附件组装成标准 RFC822 MIME 供 DaMail 入库 */
export function buildMailcomMimeSource(
  accountEmail: string,
  item: MailcomMessageItem,
  body: string,
  isHtml: boolean,
  attachments?: MimeAttachmentPart[],
  extraHeaders?: string[],
): Buffer {
  if (!attachments?.length && !extraHeaders?.length && looksLikeRfcMessage(body)) {
    return Buffer.from(body, 'utf8');
  }
  const safeId = item.remoteId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const messageId = item.messageId && /^<[^<>]+>$/.test(item.messageId) ? item.messageId : `<mailcom-${safeId}@mail.com>`;
  const headers: string[] = [
    ...(extraHeaders ?? []),
    `Message-ID: ${messageId}`,
    `Date: ${(item.receivedAt ?? new Date()).toUTCString()}`,
    `From: ${item.from ? encodeAddressHeader(item.from) : 'unknown@mail.com'}`,
    `To: ${item.to ? encodeAddressHeader(item.to) : accountEmail}`,
    ...(item.cc ? [`Cc: ${encodeAddressHeader(item.cc)}`] : []),
    `Subject: ${encodeMimeHeaderWord(item.subject)}`,
  ];
  return buildRfc822Message({
    headers,
    body: body || item.snippet || '',
    isHtml: isHtml || looksLikeHtml(body),
    attachments,
  });
}

function encodeAddressHeader(raw: string): string {
  const clean = raw.replace(/[\r\n]+/g, ' ').trim();
  const m = /^(.*?)\s*<([^<>]+)>$/.exec(clean);
  if (!m) return clean;
  const display = m[1]!.trim().replace(/^"|"$/g, '');
  const addr = m[2]!.trim();
  if (!display) return `<${addr}>`;
  return `${encodeMimeHeaderWord(display)} <${addr}>`;
}

/** 连接测试：验证密码登录 / refreshToken 并列出文件夹 */
export async function testMailcomConnection(opts: {
  email: string;
  password?: string;
  refreshToken?: string;
  proxy?: string;
}): Promise<
  | { ok: true; mailcom: true; folders: { path: string }[]; idle: false; condstore: false }
  | { ok: false; error: string }
> {
  try {
    let accessToken: string | undefined;
    if (opts.refreshToken) {
      try {
        accessToken = (await mailcomRefreshAccessToken(opts.refreshToken, opts.proxy)).accessToken;
      } catch (err) {
        if (!opts.password) throw err;
      }
    }
    if (!accessToken) {
      if (!opts.password) {
        return { ok: false, error: L('请填写 mail.com 邮箱密码', 'Enter the mail.com mailbox password') };
      }
      const login = await mailcomLogin(opts.email, opts.password, opts.proxy);
      accessToken = (await mailcomRefreshAccessToken(login.refreshToken, opts.proxy)).accessToken;
    }
    const res = await rawRequest(accessToken, '/folders', FOLDERS_ACCEPT, { absoluteURI: 'false' }, opts.proxy);
    if (res.status >= 400) {
      throw new MailcomError(L(`mail.com 文件夹接口返回 HTTP ${res.status}`, `mail.com folders API returned HTTP ${res.status}`), res.status);
    }
    const data = (await res.json()) as { folders?: unknown };
    const list = walkFolders(data?.folders);
    return {
      ok: true,
      mailcom: true,
      folders: list.map((f) => ({ path: f.path })),
      idle: false,
      condstore: false,
    };
  } catch (err) {
    return { ok: false, error: describeMailcomError(err) };
  }
}

export type MailcomSendPayload = {
  from: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject: string;
  html?: string;
  text?: string;
  attachments?: Array<{ filename: string; contentType: string; content: Buffer }>;
  inReplyTo?: string;
};

/** 解析 POST /Mailsubmission 返回的 text/event-stream 结果 */
export function parseMailcomSubmissionEvent(sseText: string): { ok: true; messageId?: string } | { ok: false; error: string } {
  let eventName = '';
  const dataLines: string[] = [];
  for (const rawLine of sseText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('event:')) eventName = line.slice(6).trim().toLowerCase();
    else if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
  }
  const data = dataLines.join('\n');
  if (eventName === 'success' || (!eventName && data.includes('/Mailsubmission/'))) {
    const lastSeg = data.split('/').pop() ?? '';
    let messageId: string | undefined;
    try {
      const decoded = decodeURIComponent(lastSeg);
      if (/^<[^<>]+>$/.test(decoded)) messageId = decoded;
    } catch {
      // ignore decode error
    }
    return { ok: true, messageId };
  }
  return {
    ok: false,
    error: data || eventName || L('mail.com 发信未返回成功事件', 'mail.com submission did not return a success event'),
  };
}

/** 通过 mail.com 安卓移动端 Mailsubmission 接口发信（服务器自动写入「已发送」） */
export async function mailcomSendMail(account: Account, input: MailcomSendPayload): Promise<{ messageId?: string }> {
  const params: Record<string, string> = {
    '@SUBMISSION-TRANSIENT-UUID': randomUUID(),
    'MailSizeLimitExceededExceptionMapper.explicitCode': 'true',
  };
  if (input.inReplyTo) {
    params['@SUBMISSION-TRANSIENT-IN-REPLY-TO'] = input.inReplyTo;
  }

  const bodyObj: Record<string, unknown> = {
    mailHeader: {
      from: input.from,
      to: input.to,
      cc: input.cc ?? [],
      bcc: input.bcc ?? [],
      subject: input.subject,
      date: Date.now(),
      priority: '3',
      dispositionNotificationTo: [],
    },
    ...(input.html ? { htmlBody: input.html } : { plaintextBody: input.text ?? '' }),
    attachments: (input.attachments ?? []).map((a) => ({
      contentType: a.contentType || 'application/octet-stream',
      filename: a.filename || 'attachment',
      base64data: a.content.toString('base64'),
    })),
  };

  const res = await accountRequest(account, '/Mailsubmission', SUBMISSION_ACCEPT, params, {
    method: 'POST',
    contentType: SUBMISSION_CONTENT_TYPE,
    body: JSON.stringify(bodyObj),
    timeoutMs: 120_000,
  });
  const sseText = await res.text();
  const parsed = parseMailcomSubmissionEvent(sseText);
  if (!parsed.ok) {
    throw new MailcomError(L(`mail.com 发信失败：${parsed.error}`, `mail.com send failed: ${parsed.error}`), res.status);
  }
  return { messageId: parsed.messageId };
}

export type MailcomFlagPatch = { seen?: boolean; flagged?: boolean; answered?: boolean };

export function formatMailcomMailUri(remoteId: string): string {
  const clean = remoteId.trim();
  if (clean.includes('/Mail/')) return clean;
  return `../../Mail/${clean}`;
}

export function formatMailcomFolderUri(folderRemoteId: string): string {
  const clean = folderRemoteId.trim();
  if (clean.includes('/Folder/')) return clean;
  return `/Folder/${clean}`;
}

type BatchUpdateResultEntry = { status?: number; detail?: string };

export function parseMailcomBatchUpdateResult(
  requestedIds: string[],
  raw: unknown,
): { succeeded: string[]; firstError: string | null } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { succeeded: [...requestedIds], firstError: null };
  }
  const map = raw as Record<string, BatchUpdateResultEntry>;
  const succeeded: string[] = [];
  let firstError: string | null = null;
  for (const id of requestedIds) {
    const entry = map[id];
    if (!entry) {
      succeeded.push(id);
      continue;
    }
    const statusOk = typeof entry.status === 'number' && entry.status >= 200 && entry.status < 300;
    const detailOk = typeof entry.detail === 'string' && entry.detail.toUpperCase() === 'SUCCESS';
    if (statusOk || detailOk) {
      succeeded.push(id);
    } else {
      firstError ??= [entry.status, entry.detail].filter((v) => v !== undefined && v !== '').join(' ') || 'FAILED';
    }
  }
  return { succeeded, firstError };
}

async function mailcomBatchUpdate(
  account: Account,
  remoteIds: string[],
  patch: Record<string, unknown>,
): Promise<string[]> {
  const ids = [...new Set(remoteIds.map((x) => x.trim()).filter(Boolean))];
  if (!ids.length) return [];
  const succeeded: string[] = [];
  let firstError: string | null = null;

  for (let i = 0; i < ids.length; i += 100) {
    const part = ids.slice(i, i + 100);
    const res = await accountRequest(account, '/MailBatchUpdate', BATCH_UPDATE_ACCEPT, undefined, {
      method: 'POST',
      contentType: BATCH_UPDATE_CONTENT_TYPE,
      body: JSON.stringify({
        ...patch,
        mailURIs: part.map(formatMailcomMailUri),
      }),
    });
    const data = await res.json().catch(() => null);
    const parsed = parseMailcomBatchUpdateResult(part, data);
    succeeded.push(...parsed.succeeded);
    firstError ??= parsed.firstError;
  }

  if (!succeeded.length && firstError) {
    throw new MailcomError(L(`mail.com 状态同步失败（${firstError}）`, `mail.com status update failed (${firstError})`));
  }
  return succeeded;
}

/** 将已读 / 星标 / 已回复标记写回 mail.com 服务器 */
export async function mailcomSetFlags(account: Account, remoteIds: string[], patch: MailcomFlagPatch): Promise<string[]> {
  const payload: Record<string, unknown> = {};
  if (patch.seen !== undefined) payload.read = patch.seen;
  if (patch.flagged !== undefined) payload.flagged = patch.flagged;
  if (patch.answered !== undefined) payload.replied = patch.answered;
  if (!Object.keys(payload).length) return remoteIds;
  return mailcomBatchUpdate(account, remoteIds, payload);
}

/** 将邮件移动到 mail.com 服务器目标文件夹 */
export async function mailcomMoveMessages(account: Account, remoteIds: string[], targetFolderRemoteId: string): Promise<string[]> {
  return mailcomBatchUpdate(account, remoteIds, {
    folderURI: formatMailcomFolderUri(targetFolderRemoteId),
  });
}

/** 彻底删除 mail.com 服务器上的邮件（POST /MailBatchDelete, moveToTrash=false） */
export async function mailcomDeleteMessages(account: Account, remoteIds: string[]): Promise<void> {
  const ids = [...new Set(remoteIds.map((x) => x.trim()).filter(Boolean))];
  if (!ids.length) return;
  for (let i = 0; i < ids.length; i += 100) {
    const part = ids.slice(i, i + 100);
    const form = new URLSearchParams();
    for (const id of part) form.append('mailURI', formatMailcomMailUri(id));
    form.set('moveToTrash', 'false');
    await accountRequest(account, '/MailBatchDelete', '*/*', undefined, {
      method: 'POST',
      contentType: 'application/x-www-form-urlencoded;charset=UTF-8',
      body: form.toString(),
    });
  }
}

export function describeMailcomError(err: unknown): string {
  if (err instanceof MailcomError) return err.message;
  const e = err as Error & { code?: string; cause?: { code?: string } };
  const code = e?.code ?? e?.cause?.code;
  if (e?.name === 'TimeoutError' || code === 'ETIMEDOUT' || code === 'UND_ERR_CONNECT_TIMEOUT') {
    return L('连接 mail.com 服务器超时，请检查网络或代理设置', 'Timed out connecting to mail.com; check network or proxy');
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return L('无法解析 mail.com 服务器地址，请检查网络', 'Could not resolve mail.com server address');
  }
  if (code === 'ECONNREFUSED' || code === 'ECONNRESET') {
    return L('连接 mail.com 失败，请检查网络或代理', 'Could not connect to mail.com; check network or proxy');
  }
  return e?.message || String(err);
}
