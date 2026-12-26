import { createHash, randomBytes, randomUUID } from 'node:crypto';
import bcrypt from 'bcryptjs';
import { eq } from 'drizzle-orm';
import * as openpgp from 'openpgp';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { accounts, type Account } from '../db/schema.js';
import { decryptSecret, encryptSecret } from '../lib/crypto.js';
import {
  buildRfc822Message,
  encodeMimeHeaderWord,
  extractPassthroughHeadersFromRaw,
  type MimeAttachmentPart,
} from '../lib/mime-build.js';
import { L } from '../i18n/index.js';
import { fetchVia, proxyUrlById } from '../services/proxy.js';

const DEFAULT_APP_VERSION = 'web-mail@5.0.147.11';
const DEFAULT_USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const APP_VERSION_URL = 'https://mail.proton.me/assets/version.json';
const BCRYPT_ALPHABET = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const BCRYPT_PREFIX = '$2y$10$';
const TIMEOUT_MS = 30_000;

export class ProtonError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: number,
    readonly authFailed = false,
  ) {
    super(message);
    this.name = 'ProtonError';
  }
}

export type ProtonHumanVerification = {
  token: string;
  method: string;
  methods: string[];
  webUrl: string;
  title?: string;
};

export type ProtonStoredSecret = {
  password: string;
  uid?: string;
  accessToken?: string;
  refreshToken?: string;
  expiresAt?: number;
  keySalts?: Record<string, string>;
};

export type ProtonFolderItem = {
  remoteId: string;
  path: string;
  name: string;
  specialUse: string | null;
  totalCount: number;
  unreadCount: number;
};

export type ProtonAddressInfo = {
  Name?: string;
  Address?: string;
};

export type ProtonMessageSummary = {
  ID: string;
  Subject?: string;
  Sender?: ProtonAddressInfo;
  ToList?: ProtonAddressInfo[];
  CCList?: ProtonAddressInfo[];
  Time?: number;
  Unread?: number;
  Starred?: number;
  LabelIDs?: string[];
  ExternalID?: string;
  MIMEType?: string;
  IsReplied?: number;
  IsRepliedAll?: number;
  Size?: number;
};

export type ProtonAttachmentMeta = {
  ID: string;
  Name?: string;
  Size?: number;
  MIMEType?: string;
  KeyPackets?: string;
  Disposition?: string;
  Headers?: Record<string, string>;
};

export type ProtonMessageDetail = ProtonMessageSummary & {
  Body?: string;
  Header?: string;
  Attachments?: ProtonAttachmentMeta[];
};

export function encodeProtonSecret(secret: ProtonStoredSecret): string {
  return encryptSecret(JSON.stringify(secret));
}

export function decodeProtonSecret(secretEnc: string): ProtonStoredSecret {
  const raw = decryptSecret(secretEnc);
  if (raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw) as ProtonStoredSecret;
      if (parsed && typeof parsed === 'object') return parsed;
    } catch {
      // fall back
    }
  }
  return { password: raw };
}

// ---- Dynamic x-pm-appversion cache ----

let cachedAppVersion = config.proton.appVersion || '';
let appVersionFetchedAt = 0;

async function resolveAppVersion(proxy?: string, force = false): Promise<string> {
  if (config.proton.appVersion) return config.proton.appVersion;
  if (!force && cachedAppVersion && Date.now() - appVersionFetchedAt < 6 * 3600_000) {
    return cachedAppVersion;
  }
  try {
    const res = await fetchVia(proxy, APP_VERSION_URL, {
      method: 'GET',
      signal: AbortSignal.timeout(15_000),
    });
    if (res.ok) {
      const data = (await res.json()) as { version?: string };
      if (typeof data?.version === 'string' && data.version.trim()) {
        cachedAppVersion = `web-mail@${data.version.trim()}`;
        appVersionFetchedAt = Date.now();
        return cachedAppVersion;
      }
    }
  } catch {
    // fall back to default
  }
  return cachedAppVersion || DEFAULT_APP_VERSION;
}

// ---- Proton SRP-6a Crypto ----

export function bcryptBase64(buf: Buffer): string {
  let out = '';
  let i = 0;
  while (i < buf.length) {
    const c1 = buf[i++]!;
    out += BCRYPT_ALPHABET[(c1 >> 2) & 0x3f];
    let c2 = (c1 & 0x03) << 4;
    if (i >= buf.length) {
      out += BCRYPT_ALPHABET[c2 & 0x3f];
      break;
    }
    const b2 = buf[i++]!;
    c2 |= (b2 >> 4) & 0x0f;
    out += BCRYPT_ALPHABET[c2 & 0x3f];
    let c3 = (b2 & 0x0f) << 2;
    if (i >= buf.length) {
      out += BCRYPT_ALPHABET[c3 & 0x3f];
      break;
    }
    const b3 = buf[i++]!;
    c3 |= (b3 >> 6) & 0x03;
    out += BCRYPT_ALPHABET[c3 & 0x3f];
    out += BCRYPT_ALPHABET[b3 & 0x3f];
  }
  return out;
}

export function expandHash(buf: Buffer): Buffer {
  return Buffer.concat(
    [0, 1, 2, 3].map((i) => createHash('sha512').update(Buffer.concat([buf, Buffer.from([i])])).digest()),
  );
}

function toBigIntLE(buf: Buffer): bigint {
  const rev = Buffer.from(buf).reverse();
  return BigInt(`0x${rev.toString('hex') || '0'}`);
}

function fromBigIntLE(n: bigint, byteLen = 256): Buffer {
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const be = Buffer.from(hex, 'hex');
  const out = Buffer.alloc(byteLen);
  for (let i = 0; i < be.length && i < byteLen; i++) out[i] = be[be.length - 1 - i]!;
  return out;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

export function extractModulus(clearsigned: string): Buffer {
  const m = clearsigned.match(
    /-----BEGIN PGP SIGNED MESSAGE-----\r?\n(?:[^\r\n]*\r?\n)*?\r?\n([\s\S]*?)\r?\n-----BEGIN PGP SIGNATURE-----/,
  );
  if (!m) throw new ProtonError(L('无法解析 Proton SRP Modulus', 'Failed to parse Proton SRP modulus'));
  return Buffer.from(m[1]!.replace(/\s+/g, ''), 'base64');
}

function cleanUserName(username: string): string {
  return username.replace(/[-._]/g, '').toLowerCase();
}

function computeHashedPassword(version: number, username: string, password: string, saltB64: string, modulus: Buffer): Buffer {
  let encodedSalt: string;
  let pwInput = password;
  if (version >= 3) {
    const salt = Buffer.from(saltB64, 'base64');
    encodedSalt = bcryptBase64(Buffer.concat([salt, Buffer.from('proton', 'utf8')])).slice(0, 22);
  } else if (version === 2) {
    encodedSalt = createHash('md5').update(cleanUserName(username), 'utf8').digest('hex').slice(0, 22);
  } else if (version === 1) {
    encodedSalt = createHash('md5').update(username.toLowerCase(), 'utf8').digest('hex').slice(0, 22);
  } else if (version === 0) {
    pwInput = createHash('sha512')
      .update(Buffer.concat([Buffer.from(username.toLowerCase(), 'utf8'), Buffer.from(password, 'utf8')]))
      .digest('base64');
    encodedSalt = createHash('md5').update(username.toLowerCase(), 'utf8').digest('hex').slice(0, 22);
  } else {
    throw new ProtonError(L(`不支持的 Proton SRP 版本：${version}`, `Unsupported Proton SRP version: ${version}`));
  }
  const crypted = bcrypt.hashSync(pwInput, `${BCRYPT_PREFIX}${encodedSalt}`);
  return expandHash(Buffer.concat([Buffer.from(crypted, 'utf8'), modulus]));
}

export function computeKeyPassphrase(password: string, keySaltB64: string): string {
  const salt = Buffer.from(keySaltB64, 'base64');
  const encodedSalt = bcryptBase64(salt).slice(0, 22);
  return bcrypt.hashSync(password, `${BCRYPT_PREFIX}${encodedSalt}`).slice(29);
}

export function computeSrpProofs(params: {
  version: number;
  username: string;
  password: string;
  saltB64: string;
  signedModulus: string;
  serverEphemeralB64: string;
}) {
  const modulus = extractModulus(params.signedModulus);
  const serverEphemeral = Buffer.from(params.serverEphemeralB64, 'base64');
  const hashedPassword = computeHashedPassword(params.version, params.username, params.password, params.saltB64, modulus);

  const N = toBigIntLE(modulus);
  const B = toBigIntLE(serverEphemeral);
  const x = toBigIntLE(hashedPassword);
  const k = toBigIntLE(expandHash(Buffer.concat([fromBigIntLE(2n), modulus]))) % N;

  let a: bigint;
  let ABytes: Buffer;
  let u: bigint;
  for (;;) {
    a = (toBigIntLE(randomBytes(256)) % (N - 5000n)) + 4097n;
    const A = modPow(2n, a, N);
    ABytes = fromBigIntLE(A);
    u = toBigIntLE(expandHash(Buffer.concat([ABytes, serverEphemeral])));
    if (u !== 0n) break;
  }

  const base = (((B - ((modPow(2n, x, N) * k) % N)) % N) + N) % N;
  const exp = (u * x + a) % (N - 1n);
  const S = modPow(base, exp, N);
  const SBytes = fromBigIntLE(S);

  const clientProof = expandHash(Buffer.concat([ABytes, serverEphemeral, SBytes]));
  const expectedServerProof = expandHash(Buffer.concat([ABytes, clientProof, SBytes]));

  return {
    clientEphemeral: ABytes.toString('base64'),
    clientProof: clientProof.toString('base64'),
    expectedServerProof: expectedServerProof.toString('base64'),
  };
}

// ---- Low-level Proton HTTP client ----

type ProtonApiResponse = {
  Code?: number;
  Error?: string;
  Details?: Record<string, unknown>;
  [key: string]: unknown;
};

function mergeSetCookies(jar: Map<string, string>, headers: { getSetCookie?: () => string[]; get(name: string): string | null }) {
  const list = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
  for (const raw of list) {
    const first = raw.split(';')[0]?.trim();
    const eqIdx = first?.indexOf('=') ?? -1;
    if (!first || eqIdx <= 0) continue;
    jar.set(first.slice(0, eqIdx).trim(), first.slice(eqIdx + 1).trim());
  }
}

function formatCookieHeader(jar: Map<string, string>): string {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

async function rawProtonReq(
  path: string,
  opts: {
    method?: string;
    body?: unknown;
    uid?: string;
    accessToken?: string;
    cookieJar?: Map<string, string>;
    extraHeaders?: Record<string, string>;
    proxy?: string;
    timeoutMs?: number;
  } = {},
): Promise<{ status: number; data: ProtonApiResponse }> {
  const sendOnce = async (appVer: string) => {
    const cookieHeader = opts.cookieJar?.size ? formatCookieHeader(opts.cookieJar) : '';
    const isForm = typeof FormData !== 'undefined' && opts.body instanceof FormData;
    const headers: Record<string, string> = {
      'user-agent': DEFAULT_USER_AGENT,
      'x-pm-appversion': appVer,
      'x-pm-locale': 'en_US',
      accept: 'application/vnd.protonmail.v1+json',
      ...(opts.body !== undefined && !isForm ? { 'content-type': 'application/json' } : {}),
      ...(cookieHeader ? { cookie: cookieHeader } : {}),
      ...(opts.uid ? { 'x-pm-uid': opts.uid } : {}),
      ...(opts.accessToken ? { authorization: `Bearer ${opts.accessToken}` } : {}),
      ...(opts.extraHeaders ?? {}),
    };
    const res = await fetchVia(opts.proxy, `${config.proton.apiBaseUrl}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      ...(opts.body !== undefined ? { body: isForm ? (opts.body as FormData) : JSON.stringify(opts.body) } : {}),
      signal: AbortSignal.timeout(opts.timeoutMs ?? TIMEOUT_MS),
    });
    if (opts.cookieJar) mergeSetCookies(opts.cookieJar, res.headers);
    const data = (await res.json().catch(() => ({}))) as ProtonApiResponse;
    return { status: res.status, data };
  };

  let appVer = await resolveAppVersion(opts.proxy, false);
  let out = await sendOnce(appVer);
  if (out.data?.Code === 5003 && !config.proton.appVersion) {
    appVer = await resolveAppVersion(opts.proxy, true);
    out = await sendOnce(appVer);
  }
  return out;
}

async function rawProtonBinaryReq(
  path: string,
  opts: { uid: string; accessToken: string; proxy?: string; timeoutMs?: number },
): Promise<{ status: number; buffer: Buffer }> {
  const sendOnce = async (appVer: string) => {
    const res = await fetchVia(opts.proxy, `${config.proton.apiBaseUrl}${path}`, {
      method: 'GET',
      headers: {
        'x-pm-appversion': appVer,
        'x-pm-uid': opts.uid,
        authorization: `Bearer ${opts.accessToken}`,
        accept: 'application/octet-stream, */*',
      },
      signal: AbortSignal.timeout(opts.timeoutMs ?? 60_000),
    });
    const buffer = Buffer.from(await res.arrayBuffer());
    return { status: res.status, buffer };
  };
  let appVer = await resolveAppVersion(opts.proxy, false);
  return sendOnce(appVer);
}

async function rawProtonFormReq(
  path: string,
  opts: { form: FormData; uid: string; accessToken: string; proxy?: string; timeoutMs?: number },
): Promise<{ status: number; data: ProtonApiResponse }> {
  const sendOnce = async (appVer: string) => {
    const res = await fetchVia(opts.proxy, `${config.proton.apiBaseUrl}${path}`, {
      method: 'POST',
      headers: {
        'x-pm-appversion': appVer,
        accept: 'application/vnd.protonmail.v1+json',
        'x-pm-uid': opts.uid,
        authorization: `Bearer ${opts.accessToken}`,
      },
      body: opts.form,
      signal: AbortSignal.timeout(opts.timeoutMs ?? 120_000),
    });
    const data = (await res.json().catch(() => ({}))) as ProtonApiResponse;
    return { status: res.status, data };
  };
  let appVer = await resolveAppVersion(opts.proxy, false);
  let out = await sendOnce(appVer);
  if (out.data?.Code === 5003 && !config.proton.appVersion) {
    appVer = await resolveAppVersion(opts.proxy, true);
    out = await sendOnce(appVer);
  }
  return out;
}

// ---- Pending login session cache (reuse test session on Add so user doesn't CAPTCHA twice!) ----

type PendingProtonSession = {
  email: string;
  password: string;
  uid: string;
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  createdAt: number;
};

const pendingSessions = new Map<string, PendingProtonSession>();
const pendingHvJars = new Map<string, { jar: Map<string, string>; createdAt: number }>();

function prunePendingSessions() {
  const cutoff = Date.now() - 10 * 60_000;
  for (const [k, v] of pendingSessions) {
    if (v.createdAt < cutoff) pendingSessions.delete(k);
  }
  for (const [k, v] of pendingHvJars) {
    if (v.createdAt < cutoff) pendingHvJars.delete(k);
  }
}

export function consumePendingProtonSession(sessionId: string, email: string): PendingProtonSession | null {
  prunePendingSessions();
  const s = pendingSessions.get(sessionId);
  if (!s || s.email.toLowerCase() !== email.trim().toLowerCase()) return null;
  pendingSessions.delete(sessionId);
  return s;
}

function parseProtonSessionInput(raw: string):
  | { kind: 'selector'; selector: string }
  | { kind: 'tokens'; uid: string; accessToken: string; refreshToken: string; expiresAt: number } {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new ProtonError(L('请粘贴 Proton 会话 Selector 或 JSON', 'Paste a Proton session Selector or JSON'), 400, undefined, true);
  }
  if (trimmed.startsWith('{')) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      throw new ProtonError(L('Proton 会话 JSON 格式不正确', 'Invalid Proton session JSON'), 400, undefined, true);
    }
    const selector = String(parsed.Selector ?? parsed.selector ?? '').trim();
    const uid = String(parsed.UID ?? parsed.uid ?? '').trim();
    const accessToken = String(parsed.AccessToken ?? parsed.accessToken ?? '').trim();
    const refreshToken = String(parsed.RefreshToken ?? parsed.refreshToken ?? '').trim();
    if (uid && accessToken && refreshToken) {
      const expiresIn = Number(parsed.ExpiresIn ?? parsed.expiresIn ?? 3600);
      return {
        kind: 'tokens',
        uid,
        accessToken,
        refreshToken,
        expiresAt: Date.now() + Math.max(300, Number.isFinite(expiresIn) ? expiresIn : 3600) * 1000,
      };
    }
    if (selector) return { kind: 'selector', selector };
    throw new ProtonError(
      L('会话 JSON 缺少 Selector 或 UID/AccessToken/RefreshToken', 'Session JSON must contain Selector or UID/AccessToken/RefreshToken'),
      400,
      undefined,
      true,
    );
  }
  const urlMatch = trimmed.match(/(?:^|[#?&])selector=([^&\s]+)/i);
  const selector = urlMatch ? decodeURIComponent(urlMatch[1]!) : trimmed.replace(/^Selector:\s*/i, '').trim();
  return { kind: 'selector', selector };
}

async function protonLoginWithSessionToken(opts: { sessionToken: string; proxy?: string }): Promise<ProtonLoginOutcome> {
  const parsed = parseProtonSessionInput(opts.sessionToken);
  if (parsed.kind === 'tokens') {
    return {
      status: 'ok',
      uid: parsed.uid,
      accessToken: parsed.accessToken,
      refreshToken: parsed.refreshToken,
      expiresAt: parsed.expiresAt,
    };
  }
  const res = await rawProtonReq(`/auth/v4/sessions/forks/${encodeURIComponent(parsed.selector)}`, {
    method: 'GET',
    proxy: opts.proxy,
  });
  if (res.data.Code !== 1000 || !res.data.UID || !res.data.AccessToken || !res.data.RefreshToken) {
    const rawErr = String(res.data.Error || '');
    console.warn('[proton] pullForkSession failed:', { status: res.status, code: res.data.Code, error: rawErr });
    throw new ProtonError(
      rawErr
        ? L(
            `Proton 会话授权码无效或已过期（Code ${res.data.Code ?? res.status}：${rawErr}），请重新在浏览器控制台获取一次 Selector`,
            `Invalid or expired Proton session Selector (Code ${res.data.Code ?? res.status}: ${rawErr}); generate a new Selector in your browser`,
          )
        : L(`拉取 Proton 会话失败（HTTP ${res.status}）`, `Failed to pull Proton session (HTTP ${res.status})`),
      res.status,
      res.data.Code,
      true,
    );
  }
  const expiresIn = Number(res.data.ExpiresIn ?? 3600);
  return {
    status: 'ok',
    uid: String(res.data.UID),
    accessToken: String(res.data.AccessToken),
    refreshToken: String(res.data.RefreshToken),
    expiresAt: Date.now() + Math.max(300, Number.isFinite(expiresIn) ? expiresIn : 3600) * 1000,
  };
}

// ---- Login + Key Unlock ----

export type ProtonLoginOutcome =
  | {
      status: 'ok';
      uid: string;
      accessToken: string;
      refreshToken: string;
      expiresAt: number;
    }
  | {
      status: 'human_verification';
      hv: ProtonHumanVerification;
      error: string;
    }
  | {
      status: 'totp_required';
      error: string;
    };

export async function protonLogin(opts: {
  email: string;
  password: string;
  proxy?: string;
  hvToken?: string;
  hvMethod?: string;
  totp?: string;
  sessionToken?: string;
}): Promise<ProtonLoginOutcome> {
  const username = opts.email.trim();
  if (!username || !opts.password) {
    throw new ProtonError(L('请填写 Proton 邮箱和密码', 'Enter your Proton email and password'), 400, undefined, true);
  }
  if (opts.sessionToken?.trim()) {
    return protonLoginWithSessionToken({ sessionToken: opts.sessionToken.trim(), proxy: opts.proxy });
  }

  prunePendingSessions();
  let cookieJar = new Map<string, string>();
  if (opts.hvToken) {
    const saved = pendingHvJars.get(opts.hvToken);
    if (saved) {
      cookieJar = saved.jar;
      pendingHvJars.delete(opts.hvToken);
    }
  }

  const infoRes = await rawProtonReq('/auth/v4/info', {
    method: 'POST',
    body: { Username: username },
    cookieJar,
    proxy: opts.proxy,
  });
  if (infoRes.data.Code !== 1000) {
    throw new ProtonError(
      String(infoRes.data.Error || L(`Proton 登录初始化失败（${infoRes.status}）`, `Proton auth info failed (${infoRes.status})`)),
      infoRes.status,
      infoRes.data.Code,
      true,
    );
  }

  const proofs = computeSrpProofs({
    version: Number(infoRes.data.Version ?? 4),
    username,
    password: opts.password,
    saltB64: String(infoRes.data.Salt ?? ''),
    signedModulus: String(infoRes.data.Modulus ?? ''),
    serverEphemeralB64: String(infoRes.data.ServerEphemeral ?? ''),
  });

  const extraHeaders: Record<string, string> = {};
  if (opts.hvToken) {
    extraHeaders['x-pm-human-verification-token-type'] = opts.hvMethod || 'captcha';
    extraHeaders['x-pm-human-verification-token'] = opts.hvToken;
  }

  const authRes = await rawProtonReq('/auth/v4', {
    method: 'POST',
    body: {
      Username: username,
      ClientEphemeral: proofs.clientEphemeral,
      ClientProof: proofs.clientProof,
      SRPSession: String(infoRes.data.SRPSession ?? ''),
    },
    cookieJar,
    extraHeaders,
    proxy: opts.proxy,
  });

  if (authRes.data.Code === 9001) {
    const details = (authRes.data.Details ?? {}) as Record<string, unknown>;
    const token = String(details.HumanVerificationToken ?? '');
    if (token) pendingHvJars.set(token, { jar: cookieJar, createdAt: Date.now() });
    const methods = Array.isArray(details.HumanVerificationMethods)
      ? details.HumanVerificationMethods.map(String)
      : ['captcha'];
    const method = methods.includes('captcha') ? 'captcha' : methods[0] || 'captcha';
    const webUrl = String(
      details.WebUrl ?? `https://verify.proton.me/?methods=${encodeURIComponent(method)}&token=${encodeURIComponent(token)}`,
    );
    return {
      status: 'human_verification',
      hv: {
        token,
        method,
        methods,
        webUrl,
        title: typeof details.Title === 'string' ? details.Title : undefined,
      },
      error: L(
        'Proton 需要先在浏览器完成一次人机验证，完成后点「已完成验证，继续」即可',
        'Proton requires human verification in your browser; complete it and continue',
      ),
    };
  }

  if (authRes.data.Code !== 1000) {
    const msg =
      authRes.data.Code === 8002
        ? L('Proton 邮箱或密码错误', 'Incorrect Proton email or password')
        : String(authRes.data.Error || L(`Proton 登录失败（Code ${authRes.data.Code ?? authRes.status}）`, `Proton sign-in failed (${authRes.data.Code ?? authRes.status})`));
    throw new ProtonError(msg, authRes.status, authRes.data.Code, true);
  }

  if (authRes.data.ServerProof && authRes.data.ServerProof !== proofs.expectedServerProof) {
    throw new ProtonError(L('Proton 服务器 SRP 校验失败', 'Proton server proof verification failed'), 502, undefined, true);
  }

  const uid = String(authRes.data.UID ?? '');
  const accessToken = String(authRes.data.AccessToken ?? '');
  const refreshToken = String(authRes.data.RefreshToken ?? '');
  const expiresIn = Number(authRes.data.ExpiresIn ?? 3600);
  const twoFa = (authRes.data['2FA'] as { Enabled?: number } | undefined)?.Enabled ?? 0;

  if (twoFa & 1) {
    if (!opts.totp?.trim()) {
      await rawProtonReq('/auth/v4', { method: 'DELETE', uid, accessToken, proxy: opts.proxy }).catch(() => {});
      return {
        status: 'totp_required',
        error: L('该 Proton 账号开启了两步验证（2FA），请填写 6 位动态验证码后重试', 'This Proton account has 2FA enabled; enter your 6-digit TOTP code'),
      };
    }
    const twoFaRes = await rawProtonReq('/auth/v4/2fa', {
      method: 'POST',
      body: { TwoFactorCode: opts.totp.trim() },
      uid,
      accessToken,
      proxy: opts.proxy,
    });
    if (twoFaRes.data.Code !== 1000) {
      await rawProtonReq('/auth/v4', { method: 'DELETE', uid, accessToken, proxy: opts.proxy }).catch(() => {});
      throw new ProtonError(
        String(twoFaRes.data.Error || L('两步验证码错误', 'Invalid 2FA code')),
        twoFaRes.status,
        twoFaRes.data.Code,
        true,
      );
    }
  }

  return {
    status: 'ok',
    uid,
    accessToken,
    refreshToken,
    expiresAt: Date.now() + Math.max(300, expiresIn) * 1000,
  };
}

// ---- Per-account token refresh & key cache ----

type CachedAuth = { uid: string; accessToken: string; expiresAt: number };
export type ProtonUnlockedAddress = {
  id: string;
  email: string;
  displayName: string;
  primaryKey: openpgp.PrivateKey | null;
};
type CachedKeyRing = {
  keys: openpgp.PrivateKey[];
  addresses: ProtonUnlockedAddress[];
  expiresAt: number;
};

const authCache = new Map<number, CachedAuth>();
const refreshLocks = new Map<number, Promise<CachedAuth>>();
const keyRingCache = new Map<number, CachedKeyRing>();

export function clearProtonCache(accountId: number) {
  authCache.delete(accountId);
  refreshLocks.delete(accountId);
  keyRingCache.delete(accountId);
}

async function refreshProtonSession(account: Account, forceRefresh = false): Promise<CachedAuth> {
  if (!forceRefresh) {
    const cached = authCache.get(account.id);
    if (cached && cached.expiresAt - Date.now() > 60_000) return cached;
  }
  const existing = refreshLocks.get(account.id);
  if (existing) return existing;

  const task = (async () => {
    const latest = (await db.query.accounts.findFirst({ where: eq(accounts.id, account.id) })) ?? account;
    const stored = decodeProtonSecret(latest.secretEnc);
    const proxy = await proxyUrlById(latest.proxyId);

    if (!forceRefresh && stored.uid && stored.accessToken && stored.expiresAt && stored.expiresAt - Date.now() > 60_000) {
      const hit: CachedAuth = { uid: stored.uid, accessToken: stored.accessToken, expiresAt: stored.expiresAt };
      authCache.set(latest.id, hit);
      return hit;
    }

    if (!stored.uid || !stored.refreshToken) {
      throw new ProtonError(
        L('Proton 会话凭证缺失，请在邮箱管理里重新编辑验证连接', 'Proton session missing; edit the account to re-verify'),
        401,
        undefined,
        true,
      );
    }

    const res = await rawProtonReq('/auth/v4/refresh', {
      method: 'POST',
      uid: stored.uid,
      body: {
        UID: stored.uid,
        RefreshToken: stored.refreshToken,
        ResponseType: 'token',
        GrantType: 'refresh_token',
        RedirectURI: 'https://protonmail.com',
      },
      proxy,
    });

    if (res.data.Code !== 1000 || !res.data.AccessToken) {
      throw new ProtonError(
        String(res.data.Error || L('Proton 会话已过期，请在邮箱管理里重新验证连接', 'Proton session expired; edit the account to re-verify')),
        res.status,
        res.data.Code,
        true,
      );
    }

    const nextUid = String(res.data.UID ?? stored.uid);
    const nextAccess = String(res.data.AccessToken);
    const nextRefresh = String(res.data.RefreshToken ?? stored.refreshToken);
    const expiresIn = Number(res.data.ExpiresIn ?? 3600);
    const expiresAt = Date.now() + Math.max(300, expiresIn) * 1000;

    const nextSecret: ProtonStoredSecret = {
      ...stored,
      uid: nextUid,
      accessToken: nextAccess,
      refreshToken: nextRefresh,
      expiresAt,
    };
    await db.update(accounts).set({ secretEnc: encodeProtonSecret(nextSecret) }).where(eq(accounts.id, latest.id));
    const fresh: CachedAuth = { uid: nextUid, accessToken: nextAccess, expiresAt };
    authCache.set(latest.id, fresh);
    return fresh;
  })().finally(() => {
    if (refreshLocks.get(account.id) === task) refreshLocks.delete(account.id);
  });

  refreshLocks.set(account.id, task);
  return task;
}

const MAX_PROTON_TRANSIENT_RETRIES = 3;
const sleepProton = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function protonAccountReq(
  account: Account,
  path: string,
  opts: { method?: string; body?: unknown; timeoutMs?: number } = {},
): Promise<ProtonApiResponse> {
  const proxy = await proxyUrlById(account.proxyId);
  const method = (opts.method ?? 'GET').toUpperCase();
  const isSend = method === 'POST' && /^\/mail\/v4\/messages\/[^/?]+/.test(path);

  for (let attempt = 0; ; attempt++) {
    let session = await refreshProtonSession(account, false);
    let res = await rawProtonReq(path, {
      ...opts,
      uid: session.uid,
      accessToken: session.accessToken,
      proxy,
    });

    if (res.status === 401 || res.data.Code === 401) {
      authCache.delete(account.id);
      session = await refreshProtonSession(account, true);
      res = await rawProtonReq(path, {
        ...opts,
        uid: session.uid,
        accessToken: session.accessToken,
        proxy,
      });
    }

    const retryable = isSend ? res.status === 429 : [429, 502, 503, 504].includes(res.status);
    if (retryable && attempt < MAX_PROTON_TRANSIENT_RETRIES) {
      await sleepProton(Math.min(2 ** attempt * 3, 60) * 1000);
      continue;
    }

    if (res.status >= 400 || (res.data.Code !== undefined && res.data.Code !== 1000 && res.data.Code !== 1001)) {
      throw new ProtonError(
        String(res.data.Error || L(`Proton 接口请求失败（HTTP ${res.status}）`, `Proton API request failed (HTTP ${res.status})`)),
        res.status,
        res.data.Code,
        res.status === 401,
      );
    }
    if (res.data.Code === 1001 && Array.isArray(res.data.Responses)) {
      const responses = res.data.Responses as Array<{ Response?: { Code?: number; Error?: string } }>;
      const okCount = responses.filter((r) => r.Response?.Code === 1000).length;
      if (responses.length > 0 && okCount === 0) {
        const firstErr = responses.find((r) => r.Response?.Error)?.Response;
        throw new ProtonError(
          String(firstErr?.Error || L('Proton 批量操作失败', 'Proton batch operation failed')),
          res.status,
          firstErr?.Code ?? 1001,
        );
      }
    }
    return res.data;
  }
}

async function protonAccountBinaryReq(account: Account, path: string, timeoutMs = 60_000): Promise<Buffer> {
  const proxy = await proxyUrlById(account.proxyId);
  for (let attempt = 0; ; attempt++) {
    let session = await refreshProtonSession(account, false);
    let res = await rawProtonBinaryReq(path, { uid: session.uid, accessToken: session.accessToken, proxy, timeoutMs });
    if (res.status === 401) {
      authCache.delete(account.id);
      session = await refreshProtonSession(account, true);
      res = await rawProtonBinaryReq(path, { uid: session.uid, accessToken: session.accessToken, proxy, timeoutMs });
    }
    if ([429, 502, 503, 504].includes(res.status) && attempt < MAX_PROTON_TRANSIENT_RETRIES) {
      await sleepProton(Math.min(2 ** attempt * 3, 60) * 1000);
      continue;
    }
    if (res.status >= 400) {
      throw new ProtonError(L(`Proton 附件下载失败（HTTP ${res.status}）`, `Proton attachment download failed (HTTP ${res.status})`), res.status, undefined, res.status === 401);
    }
    return res.buffer;
  }
}

async function protonAccountFormReq(account: Account, path: string, buildForm: () => FormData, timeoutMs = 120_000): Promise<ProtonApiResponse> {
  const proxy = await proxyUrlById(account.proxyId);
  let session = await refreshProtonSession(account, false);
  let res = await rawProtonFormReq(path, { form: buildForm(), uid: session.uid, accessToken: session.accessToken, proxy, timeoutMs });
  if (res.status === 401 || res.data.Code === 401) {
    authCache.delete(account.id);
    session = await refreshProtonSession(account, true);
    res = await rawProtonFormReq(path, { form: buildForm(), uid: session.uid, accessToken: session.accessToken, proxy, timeoutMs });
  }
  if (res.status >= 400 || (res.data.Code !== undefined && res.data.Code !== 1000)) {
    throw new ProtonError(
      String(res.data.Error || L(`Proton 附件上传失败（HTTP ${res.status}）`, `Proton attachment upload failed (HTTP ${res.status})`)),
      res.status,
      res.data.Code,
      res.status === 401,
    );
  }
  return res.data;
}

// ---- OpenPGP Key Unlock & Decryption ----

async function unlockLockedScope(
  username: string,
  password: string,
  uid: string,
  accessToken: string,
  proxy?: string,
): Promise<boolean> {
  const cookieJar = new Map<string, string>();
  const infoRes = await rawProtonReq('/auth/v4/info', {
    method: 'POST',
    body: username ? { Username: username } : {},
    uid,
    accessToken,
    cookieJar,
    proxy,
  });
  if (infoRes.data.Code !== 1000) {
    console.warn('[proton] unlock /auth/v4/info failed:', { status: infoRes.status, code: infoRes.data.Code, error: infoRes.data.Error });
    return false;
  }
  const proofs = computeSrpProofs({
    version: Number(infoRes.data.Version ?? 4),
    username: username || String(infoRes.data.Username ?? ''),
    password,
    saltB64: String(infoRes.data.Salt ?? ''),
    signedModulus: String(infoRes.data.Modulus ?? ''),
    serverEphemeralB64: String(infoRes.data.ServerEphemeral ?? ''),
  });
  const unlockRes = await rawProtonReq('/core/v4/users/unlock', {
    method: 'PUT',
    body: {
      ClientEphemeral: proofs.clientEphemeral,
      ClientProof: proofs.clientProof,
      SRPSession: String(infoRes.data.SRPSession ?? ''),
    },
    uid,
    accessToken,
    cookieJar,
    proxy,
  });
  if (unlockRes.data.Code !== 1000) {
    console.warn('[proton] PUT /core/v4/users/unlock failed:', { status: unlockRes.status, code: unlockRes.data.Code, error: unlockRes.data.Error });
    return false;
  }
  return true;
}

async function unlockKeysWithSession(
  password: string,
  uid: string,
  accessToken: string,
  proxy?: string,
  opts?: { email?: string; cachedKeySalts?: Record<string, string> },
): Promise<{ keys: openpgp.PrivateKey[]; addresses: ProtonUnlockedAddress[]; keySalts: Record<string, string> }> {
  const saltMap = new Map<string, string>(Object.entries(opts?.cachedKeySalts ?? {}));
  const [userRes, addrRes] = await Promise.all([
    rawProtonReq('/core/v4/users', { uid, accessToken, proxy }),
    rawProtonReq('/core/v4/addresses', { uid, accessToken, proxy }),
  ]);
  if (userRes.data.Code !== 1000) {
    throw new ProtonError(String(userRes.data.Error || 'Failed to load Proton user'), userRes.status, userRes.data.Code);
  }

  const user = userRes.data.User as { Email?: string; Name?: string; Keys?: Array<{ ID: string; PrivateKey: string }> } | undefined;
  const missingUserSalt = (user?.Keys ?? []).some((uk) => uk.ID && !saltMap.has(uk.ID));
  if (saltMap.size === 0 || missingUserSalt) {
    let saltRes = await rawProtonReq('/core/v4/keys/salts', { uid, accessToken, proxy });
    if ((saltRes.data.Code === 9101 || saltRes.status === 403) && password) {
      const unlockUser = opts?.email || user?.Email || user?.Name || '';
      const unlocked = await unlockLockedScope(unlockUser, password, uid, accessToken, proxy);
      if (unlocked) {
        saltRes = await rawProtonReq('/core/v4/keys/salts', { uid, accessToken, proxy });
      }
    }
    const keySalts = (saltRes.data.KeySalts as Array<{ ID: string; KeySalt?: string | null }> | undefined) ?? [];
    for (const s of keySalts) {
      if (s.ID && s.KeySalt) saltMap.set(s.ID, s.KeySalt);
    }
  }

  const userKeys: openpgp.PrivateKey[] = [];
  for (const uk of user?.Keys ?? []) {
    const ks = saltMap.get(uk.ID);
    if (!ks || !uk.PrivateKey) continue;
    try {
      const passphrase = computeKeyPassphrase(password, ks);
      const priv = await openpgp.readPrivateKey({ armoredKey: uk.PrivateKey });
      userKeys.push(await openpgp.decryptKey({ privateKey: priv, passphrase }));
    } catch {
      // skip inactive / differently-encrypted legacy key
    }
  }

  const rawAddresses =
    (addrRes.data.Addresses as
      | Array<{
          ID: string;
          Email?: string;
          DisplayName?: string;
          Status?: number;
          Send?: number;
          Keys?: Array<{ ID: string; Primary?: number; Active?: number; PrivateKey: string; Token?: string | null }>;
        }>
      | undefined) ?? [];
  const addrKeys: openpgp.PrivateKey[] = [];
  const unlockedAddresses: ProtonUnlockedAddress[] = [];
  for (const addr of rawAddresses) {
    let primaryKey: openpgp.PrivateKey | null = null;
    for (const ak of addr.Keys ?? []) {
      if (!ak.PrivateKey) continue;
      try {
        let passphrase: string | undefined;
        if (ak.Token && userKeys.length) {
          const msg = await openpgp.readMessage({ armoredMessage: ak.Token });
          const { data } = await openpgp.decrypt({ message: msg, decryptionKeys: userKeys });
          passphrase = String(data);
        } else {
          const ks = saltMap.get(ak.ID);
          if (ks) passphrase = computeKeyPassphrase(password, ks);
        }
        if (!passphrase) continue;
        const priv = await openpgp.readPrivateKey({ armoredKey: ak.PrivateKey });
        const unlocked = await openpgp.decryptKey({ privateKey: priv, passphrase });
        addrKeys.push(unlocked);
        if (!primaryKey || ak.Primary === 1) primaryKey = unlocked;
      } catch {
        // skip non-decryptable legacy key
      }
    }
    if (addr.ID && addr.Email) {
      unlockedAddresses.push({
        id: String(addr.ID),
        email: String(addr.Email).trim(),
        displayName: String(addr.DisplayName || '').trim(),
        primaryKey,
      });
    }
  }

  const all = [...addrKeys, ...userKeys];
  if (!all.length) {
    throw new ProtonError(
      L(
        '无法解封 Proton 邮箱密钥（请检查登录密码是否正确；暂不支持双密码模式的独立邮箱密码）',
        'Failed to unlock Proton mailbox keys (check password; two-password mode not yet supported)',
      ),
      400,
      undefined,
      true,
    );
  }
  return { keys: all, addresses: unlockedAddresses, keySalts: Object.fromEntries(saltMap.entries()) };
}

async function getAccountProtonKeyRing(account: Account): Promise<CachedKeyRing> {
  const cached = keyRingCache.get(account.id);
  if (cached && cached.expiresAt > Date.now()) return cached;

  const latest = (await db.query.accounts.findFirst({ where: eq(accounts.id, account.id) })) ?? account;
  const stored = decodeProtonSecret(latest.secretEnc);
  const session = await refreshProtonSession(latest, false);
  const proxy = await proxyUrlById(latest.proxyId);

  const unlocked = await unlockKeysWithSession(stored.password, session.uid, session.accessToken, proxy, {
    email: latest.email,
    cachedKeySalts: stored.keySalts,
  });
  if (Object.keys(unlocked.keySalts).length > Object.keys(stored.keySalts ?? {}).length) {
    await db
      .update(accounts)
      .set({ secretEnc: encodeProtonSecret({ ...stored, keySalts: unlocked.keySalts }) })
      .where(eq(accounts.id, latest.id));
  }
  const entry: CachedKeyRing = { keys: unlocked.keys, addresses: unlocked.addresses, expiresAt: Date.now() + 30 * 60_000 };
  keyRingCache.set(latest.id, entry);
  return entry;
}

export async function getAccountProtonKeys(account: Account): Promise<openpgp.PrivateKey[]> {
  return (await getAccountProtonKeyRing(account)).keys;
}

// ---- Folders & Messages ----

const SYSTEM_FOLDERS: Array<{ remoteId: string; path: string; name: string; specialUse: string }> = [
  { remoteId: '0', path: 'INBOX', name: 'INBOX', specialUse: '\\Inbox' },
  { remoteId: '7', path: 'Sent', name: 'Sent', specialUse: '\\Sent' },
  { remoteId: '8', path: 'Drafts', name: 'Drafts', specialUse: '\\Drafts' },
  { remoteId: '4', path: 'Spam', name: 'Spam', specialUse: '\\Junk' },
  { remoteId: '3', path: 'Trash', name: 'Trash', specialUse: '\\Trash' },
  { remoteId: '6', path: 'Archive', name: 'Archive', specialUse: '\\Archive' },
];

async function listFoldersWithSession(uid: string, accessToken: string, proxy?: string): Promise<ProtonFolderItem[]> {
  const [countsRes, labelsRes] = await Promise.all([
    rawProtonReq('/mail/v4/messages/count', { uid, accessToken, proxy }),
    rawProtonReq('/core/v4/labels?Type=3', { uid, accessToken, proxy }),
  ]);

  const counts = new Map<string, { total: number; unread: number }>();
  for (const row of (countsRes.data.Counts as Array<{ LabelID: string; Total: number; Unread: number }> | undefined) ?? []) {
    counts.set(String(row.LabelID), { total: Number(row.Total ?? 0), unread: Number(row.Unread ?? 0) });
  }

  const out: ProtonFolderItem[] = SYSTEM_FOLDERS.map((f) => {
    const c = counts.get(f.remoteId);
    return {
      ...f,
      totalCount: c?.total ?? 0,
      unreadCount: c?.unread ?? 0,
    };
  });

  const customFolders = (labelsRes.data.Labels as Array<{ ID: string; Name: string; Path?: string }> | undefined) ?? [];
  for (const lf of customFolders) {
    const id = String(lf.ID);
    const c = counts.get(id);
    const path = String(lf.Path || lf.Name || id);
    out.push({
      remoteId: id,
      path,
      name: String(lf.Name || path),
      specialUse: null,
      totalCount: c?.total ?? 0,
      unreadCount: c?.unread ?? 0,
    });
  }
  return out;
}

export async function protonListFolders(account: Account): Promise<ProtonFolderItem[]> {
  const proxy = await proxyUrlById(account.proxyId);
  const session = await refreshProtonSession(account, false);
  try {
    return await listFoldersWithSession(session.uid, session.accessToken, proxy);
  } catch (err) {
    if (err instanceof ProtonError && err.status === 401) {
      authCache.delete(account.id);
      const next = await refreshProtonSession(account, true);
      return listFoldersWithSession(next.uid, next.accessToken, proxy);
    }
    throw err;
  }
}

export async function protonListMessages(account: Account, labelId: string, pageSize = 50): Promise<ProtonMessageSummary[]> {
  const data = await protonAccountReq(
    account,
    `/mail/v4/messages?LabelID=${encodeURIComponent(labelId)}&PageSize=${Math.min(100, Math.max(1, pageSize))}&Sort=Time&Desc=1`,
  );
  return (data.Messages as ProtonMessageSummary[] | undefined) ?? [];
}

export async function protonGetMessage(account: Account, messageId: string): Promise<ProtonMessageDetail> {
  const data = await protonAccountReq(account, `/mail/v4/messages/${encodeURIComponent(messageId)}`);
  const msg = data.Message as ProtonMessageDetail | undefined;
  if (!msg) throw new ProtonError(L('Proton 邮件不存在', 'Proton message not found'), 404);
  return msg;
}

// ---- Message Decryption & MIME Synthesis ----

function formatProtonAddr(a?: ProtonAddressInfo | null): string | null {
  if (!a?.Address) return null;
  const addr = a.Address.trim();
  const name = a.Name?.trim().replace(/[\r\n"]/g, '');
  if (!name || name.toLowerCase() === addr.toLowerCase()) return addr;
  return `${encodeMimeHeaderWord(name)} <${addr}>`;
}

function formatProtonAddrList(list?: ProtonAddressInfo[]): string | null {
  if (!list?.length) return null;
  const parts = list.map(formatProtonAddr).filter((v): v is string => Boolean(v));
  return parts.length ? parts.join(', ') : null;
}

/** 解密 Proton 附件（拼接 PKESK KeyPackets 与密文 DataPacket 后用账户私钥解密） */
export async function decryptProtonAttachmentBytes(
  keyPacketsB64: string,
  dataPacket: Uint8Array,
  keys: openpgp.PrivateKey[],
): Promise<Buffer> {
  const keyPackets = Buffer.from(keyPacketsB64, 'base64');
  const combined = Buffer.concat([keyPackets, Buffer.from(dataPacket)]);
  const pgpMsg = await openpgp.readMessage({ binaryMessage: combined });
  const { data } = await openpgp.decrypt({ message: pgpMsg, decryptionKeys: keys, format: 'binary' });
  return Buffer.from(data);
}

/** 下载并解密 Proton 邮件附件（跳过超限附件，单个失败不阻塞正文入库） */
export async function protonDownloadAttachments(
  account: Account,
  detail: ProtonMessageDetail,
  keys: openpgp.PrivateKey[],
): Promise<MimeAttachmentPart[]> {
  const list = detail.Attachments ?? [];
  if (!list.length) return [];
  const maxPerAtt = config.maxAttachmentBytes;
  const maxTotal = Math.max(config.maxMessageBytes, maxPerAtt);
  let totalBytes = 0;
  const out: MimeAttachmentPart[] = [];

  for (const att of list) {
    if (!att.ID || !att.KeyPackets) continue;
    if (att.Size && (att.Size > maxPerAtt || totalBytes + att.Size > maxTotal)) continue;
    try {
      const encBuf = await protonAccountBinaryReq(account, `/mail/v4/attachments/${encodeURIComponent(att.ID)}`);
      const plain = await decryptProtonAttachmentBytes(att.KeyPackets, encBuf, keys);
      if (!plain.length || plain.length > maxPerAtt || totalBytes + plain.length > maxTotal) continue;
      totalBytes += plain.length;
      const cidHeader = att.Headers?.['content-id'] ?? att.Headers?.['Content-ID'] ?? null;
      out.push({
        filename: att.Name?.trim() || 'attachment',
        contentType: att.MIMEType?.trim() || 'application/octet-stream',
        content: plain,
        contentId: cidHeader,
        inline: (att.Disposition ?? '').toLowerCase() === 'inline' || Boolean(cidHeader),
      });
    } catch (err) {
      if (err instanceof ProtonError && err.status === 401) throw err;
      console.warn(`[proton:${account.id}] 下载或解密附件 ${att.Name ?? att.ID} 失败：`, (err as Error).message);
    }
  }
  return out;
}

export async function decryptProtonMessageToMime(
  accountEmail: string,
  detail: ProtonMessageDetail,
  keys: openpgp.PrivateKey[],
  attachments?: MimeAttachmentPart[],
): Promise<Buffer> {
  let decrypted = '';
  const body = detail.Body ?? '';
  if (body.includes('-----BEGIN PGP MESSAGE-----')) {
    const pgpMsg = await openpgp.readMessage({ armoredMessage: body });
    const { data } = await openpgp.decrypt({ message: pgpMsg, decryptionKeys: keys });
    decrypted = String(data);
  } else {
    decrypted = body;
  }

  const passthroughHeaders = extractPassthroughHeadersFromRaw(detail.Header);

  // PGP/MIME (multipart/mixed) 解密后本身就是完整的 RFC822 MIME 结构
  if (!attachments?.length && detail.MIMEType === 'multipart/mixed' && /\r?\n\r?\n/.test(decrypted.slice(0, 4096))) {
    // 若缺少标准顶层头或 Authentication-Results，把 Proton 原始头补在最前面
    const head = decrypted.slice(0, 4096).toLowerCase();
    const extraAuth = passthroughHeaders.filter((h) => !head.includes(`${h.slice(0, h.indexOf(':')).toLowerCase()}:`));
    if (head.includes('from:') && head.includes('subject:')) {
      return Buffer.from(extraAuth.length ? `${extraAuth.join('\r\n')}\r\n${decrypted}` : decrypted, 'utf8');
    }
    const prefixHeaders: string[] = [...extraAuth];
    if (!head.includes('message-id:')) {
      const extId = detail.ExternalID && /^<[^<>]+>$/.test(detail.ExternalID) ? detail.ExternalID : `<proton-${detail.ID}@proton.me>`;
      prefixHeaders.push(`Message-ID: ${extId}`);
    }
    if (!head.includes('date:')) prefixHeaders.push(`Date: ${new Date((detail.Time ?? Math.floor(Date.now() / 1000)) * 1000).toUTCString()}`);
    if (!head.includes('from:')) prefixHeaders.push(`From: ${formatProtonAddr(detail.Sender) ?? 'unknown@proton.me'}`);
    if (!head.includes('to:')) prefixHeaders.push(`To: ${formatProtonAddrList(detail.ToList) ?? accountEmail}`);
    const cc = formatProtonAddrList(detail.CCList);
    if (cc && !head.includes('cc:')) prefixHeaders.push(`Cc: ${cc}`);
    if (!head.includes('subject:')) prefixHeaders.push(`Subject: ${encodeMimeHeaderWord(detail.Subject ?? '')}`);
    return Buffer.from(`${prefixHeaders.join('\r\n')}\r\n${decrypted}`, 'utf8');
  }

  const extId = detail.ExternalID && /^<[^<>]+>$/.test(detail.ExternalID) ? detail.ExternalID : `<proton-${detail.ID}@proton.me>`;
  const isHtml = detail.MIMEType === 'text/html' || /<(?:!doctype\s+html|html|body|div|p|table|br)\b/i.test(decrypted.slice(0, 2048));
  const cc = formatProtonAddrList(detail.CCList);
  const headers: string[] = [
    ...passthroughHeaders,
    `Message-ID: ${extId}`,
    `Date: ${new Date((detail.Time ?? Math.floor(Date.now() / 1000)) * 1000).toUTCString()}`,
    `From: ${formatProtonAddr(detail.Sender) ?? 'unknown@proton.me'}`,
    `To: ${formatProtonAddrList(detail.ToList) ?? accountEmail}`,
    ...(cc ? [`Cc: ${cc}`] : []),
    `Subject: ${encodeMimeHeaderWord(detail.Subject ?? '')}`,
  ];
  return buildRfc822Message({ headers, body: decrypted, isHtml, attachments });
}

// ---- Native Sending (Draft -> Attachments -> Send Packages) ----

export type ProtonSendPayload = {
  fromAddress?: string;
  fromName?: string;
  to: Array<{ name?: string; address: string }>;
  cc?: Array<{ name?: string; address: string }>;
  bcc?: Array<{ name?: string; address: string }>;
  subject: string;
  html?: string;
  text?: string;
  inReplyTo?: string;
  attachments?: Array<{ filename: string; contentType: string; content: Buffer }>;
};

async function toUint8Array(
  value: Uint8Array | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>,
): Promise<Uint8Array> {
  if (value instanceof Uint8Array) return value;
  const chunks: Uint8Array[] = [];
  if (typeof (value as ReadableStream<Uint8Array>).getReader === 'function') {
    const reader = (value as ReadableStream<Uint8Array>).getReader();
    while (true) {
      const { done, value: chunk } = await reader.read();
      if (done) break;
      if (chunk) chunks.push(chunk);
    }
  } else {
    for await (const chunk of value as AsyncIterable<Uint8Array>) {
      if (chunk) chunks.push(chunk);
    }
  }
  return new Uint8Array(Buffer.concat(chunks));
}

export async function splitPgpPackets(
  armoredOrBinary: string | Uint8Array,
): Promise<{ keyPackets: Uint8Array; dataPacket: Uint8Array }> {
  const msg =
    typeof armoredOrBinary === 'string'
      ? await openpgp.readMessage({ armoredMessage: armoredOrBinary })
      : await openpgp.readMessage({ binaryMessage: armoredOrBinary });
  const keyPackets = await toUint8Array(
    msg.packets.filterByTag(openpgp.enums.packet.publicKeyEncryptedSessionKey).write() as Uint8Array | ReadableStream<Uint8Array>,
  );
  const dataPacket = await toUint8Array(
    msg.packets
      .filterByTag(
        openpgp.enums.packet.symEncryptedIntegrityProtectedData,
        openpgp.enums.packet.symmetricallyEncryptedData,
        openpgp.enums.packet.aeadEncryptedData,
      )
      .write() as Uint8Array | ReadableStream<Uint8Array>,
  );
  return { keyPackets, dataPacket };
}

/** 通过 Proton 原生接口发信：自动兼容 Proton 内部端到端加密（Type 1）和外部明文投递（Type 4），支持附件 */
export async function protonSendMail(account: Account, input: ProtonSendPayload): Promise<{ messageId?: string }> {
  const keyRing = await getAccountProtonKeyRing(account);
  const targetEmail = (input.fromAddress || account.email).trim().toLowerCase();
  const senderAddr =
    keyRing.addresses.find((a) => a.email.toLowerCase() === targetEmail && a.primaryKey) ??
    keyRing.addresses.find((a) => a.primaryKey);
  if (!senderAddr?.primaryKey) {
    throw new ProtonError(L('未找到可用的 Proton 发信地址密钥', 'No usable Proton address key found for sending'), 400);
  }

  const senderPrivKey = senderAddr.primaryKey;
  const senderPubKey = senderPrivKey.toPublic();
  const mimeType = input.html ? 'text/html' : 'text/plain';
  const bodyContent = input.html ?? input.text ?? '';

  // 1. 生成草稿密文（签名 + 加密，用于本邮箱与 Proton 内部收件人 Type 1）
  const signedSessionKey = { data: new Uint8Array(randomBytes(32)), algorithm: 'aes256' as const };
  const draftArmoredBody = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: bodyContent }),
    encryptionKeys: senderPubKey,
    signingKeys: senderPrivKey,
    sessionKey: signedSessionKey,
    format: 'armored',
  });
  const signedPackets = await splitPgpPackets(draftArmoredBody);

  // 2. 创建远端草稿
  const mapList = (list?: Array<{ name?: string; address: string }>) =>
    (list ?? []).map((r) => ({ Name: r.name?.trim() || r.address, Address: r.address.trim() }));
  const draftRes = await protonAccountReq(account, '/mail/v4/messages', {
    method: 'POST',
    body: {
      Message: {
        AddressID: senderAddr.id,
        Subject: input.subject,
        Sender: { Name: input.fromName?.trim() || senderAddr.displayName || senderAddr.email, Address: senderAddr.email },
        ToList: mapList(input.to),
        CCList: mapList(input.cc),
        BCCList: mapList(input.bcc),
        MIMEType: mimeType,
        Body: draftArmoredBody,
        ...(input.inReplyTo ? { ExternalID: input.inReplyTo } : {}),
      },
      AttachmentKeyPackets: {},
    },
  });
  const draftId = String((draftRes.Message as { ID?: string } | undefined)?.ID ?? '');
  if (!draftId) {
    throw new ProtonError(L('Proton 创建远端草稿失败', 'Failed to create Proton remote draft'), 500);
  }

  // 3. 上传并加密附件（如有）
  const uploadedAttachments: Array<{ id: string; sessionKey: { data: Uint8Array; algorithm: 'aes256' } }> = [];
  for (const att of input.attachments ?? []) {
    const attSessionKey = { data: new Uint8Array(randomBytes(32)), algorithm: 'aes256' as const };
    const encBinary = await openpgp.encrypt({
      message: await openpgp.createMessage({ binary: new Uint8Array(att.content) }),
      encryptionKeys: senderPubKey,
      sessionKey: attSessionKey,
      format: 'binary',
    });
    const { keyPackets, dataPacket } = await splitPgpPackets(encBinary);
    const sigBytes = await openpgp.sign({
      message: await openpgp.createMessage({ binary: new Uint8Array(att.content) }),
      signingKeys: senderPrivKey,
      detached: true,
      format: 'binary',
    });
    const uploadRes = await protonAccountFormReq(account, '/mail/v4/attachments', () => {
      const form = new FormData();
      form.append('Filename', att.filename || 'attachment');
      form.append('MessageID', draftId);
      form.append('MIMEType', att.contentType || 'application/octet-stream');
      form.append('Disposition', 'attachment');
      form.append('KeyPackets', new Blob([Buffer.from(keyPackets)], { type: 'application/octet-stream' }), 'KeyPackets');
      form.append('DataPacket', new Blob([Buffer.from(dataPacket)], { type: 'application/octet-stream' }), 'DataPacket');
      form.append('Signature', new Blob([Buffer.from(sigBytes)], { type: 'application/octet-stream' }), 'Signature');
      return form;
    });
    const attId = String((uploadRes.Attachment as { ID?: string } | undefined)?.ID ?? '');
    if (attId) uploadedAttachments.push({ id: attId, sessionKey: attSessionKey });
  }

  // 4. 查询每个收件人的公钥，拆分 Proton 内部（Type 1）与外部收件人（Type 4）
  const allRecipients = [...new Set([...input.to, ...(input.cc ?? []), ...(input.bcc ?? [])].map((r) => r.address.trim()).filter(Boolean))];
  const internalAddresses: Record<string, Record<string, unknown>> = {};
  const externalAddresses: Record<string, Record<string, unknown>> = {};

  for (const email of allRecipients) {
    let pubKey: openpgp.PublicKey | null = null;
    try {
      const keyRes = await protonAccountReq(account, `/core/v4/keys?Email=${encodeURIComponent(email)}`);
      const recipientType = Number(keyRes.RecipientType ?? 0);
      const keyList = (keyRes.Keys as Array<{ PublicKey?: string; Flags?: number }> | undefined) ?? [];
      if (recipientType === 1 && keyList.length) {
        const candidate = keyList.find((k) => k.PublicKey && ((k.Flags ?? 3) & 2) !== 0) ?? keyList.find((k) => k.PublicKey);
        if (candidate?.PublicKey) {
          pubKey = await openpgp.readKey({ armoredKey: candidate.PublicKey });
        }
      }
    } catch {
      // treat lookup errors as external clear delivery
    }

    if (pubKey) {
      const bodyKeyPacket = await openpgp.encryptSessionKey({
        data: signedSessionKey.data,
        algorithm: signedSessionKey.algorithm,
        encryptionKeys: pubKey,
      });
      const attKeyPackets: Record<string, string> = {};
      for (const att of uploadedAttachments) {
        const pkt = await openpgp.encryptSessionKey({
          data: att.sessionKey.data,
          algorithm: att.sessionKey.algorithm,
          encryptionKeys: pubKey,
        });
        attKeyPackets[att.id] = Buffer.from(pkt).toString('base64');
      }
      internalAddresses[email] = {
        Type: 1,
        Signature: 1,
        BodyKeyPacket: Buffer.from(bodyKeyPacket).toString('base64'),
        ...(uploadedAttachments.length ? { AttachmentKeyPackets: attKeyPackets } : {}),
      };
    } else {
      externalAddresses[email] = { Type: 4, Signature: 0 };
    }
  }

  const packages: Array<Record<string, unknown>> = [];
  if (Object.keys(internalAddresses).length) {
    packages.push({
      Addresses: internalAddresses,
      MIMEType: mimeType,
      Type: 1,
      Body: Buffer.from(signedPackets.dataPacket).toString('base64'),
    });
  }
  if (Object.keys(externalAddresses).length) {
    // 外部收件人（Type 4）同样提交带发送方签名的加密体 + BodyKey：Proton 服务器校验签名后解包并以标准邮件明文投递
    const attachmentKeys: Record<string, { Key: string; Algorithm: string }> = {};
    for (const att of uploadedAttachments) {
      attachmentKeys[att.id] = { Key: Buffer.from(att.sessionKey.data).toString('base64'), Algorithm: att.sessionKey.algorithm };
    }
    packages.push({
      Addresses: externalAddresses,
      MIMEType: mimeType,
      Type: 4,
      Body: Buffer.from(signedPackets.dataPacket).toString('base64'),
      BodyKey: { Key: Buffer.from(signedSessionKey.data).toString('base64'), Algorithm: signedSessionKey.algorithm },
      ...(uploadedAttachments.length ? { AttachmentKeys: attachmentKeys } : {}),
    });
  }

  // 5. 提交发送
  const sendRes = await protonAccountReq(account, `/mail/v4/messages/${encodeURIComponent(draftId)}`, {
    method: 'POST',
    body: {
      AutoSaveContacts: 0,
      Packages: packages,
    },
    timeoutMs: 120_000,
  });
  const sent = sendRes.Sent as { ExternalID?: string } | undefined;
  return { messageId: sent?.ExternalID };
}

// ---- Actions (read / star / move / delete) ----

export async function protonSetRead(account: Account, remoteIds: string[], read: boolean) {
  await protonAccountReq(account, read ? '/mail/v4/messages/read' : '/mail/v4/messages/unread', {
    method: 'PUT',
    body: { IDs: remoteIds },
  });
}

export async function protonSetStarred(account: Account, remoteIds: string[], starred: boolean) {
  await protonAccountReq(account, starred ? '/mail/v4/messages/label' : '/mail/v4/messages/unlabel', {
    method: 'PUT',
    body: { LabelID: '10', IDs: remoteIds },
  });
}

export async function protonMoveMessages(account: Account, remoteIds: string[], destLabelId: string) {
  await protonAccountReq(account, '/mail/v4/messages/label', {
    method: 'PUT',
    body: { LabelID: destLabelId, IDs: remoteIds },
  });
}

export async function protonDeleteMessages(account: Account, remoteIds: string[]) {
  await protonAccountReq(account, '/mail/v4/messages/delete', {
    method: 'PUT',
    body: { IDs: remoteIds },
  });
}

// ---- Connection Test ----

export type ProtonTestResult =
  | {
      ok: true;
      proton: true;
      protonSessionId?: string;
      folders: { path: string }[];
      idle: false;
      condstore: false;
    }
  | {
      ok: false;
      error: string;
      humanVerification?: ProtonHumanVerification;
      totpRequired?: boolean;
    };

export async function testProtonConnection(opts: {
  email: string;
  password?: string;
  existingAccount?: Account;
  proxy?: string;
  hvToken?: string;
  hvMethod?: string;
  totp?: string;
  sessionToken?: string;
}): Promise<ProtonTestResult> {
  try {
    // 编辑已有账户且未改密码：直接复用现有会话列文件夹
    if (!opts.password && opts.existingAccount?.protocol === 'proton') {
      const list = await protonListFolders({ ...opts.existingAccount });
      return { ok: true, proton: true, folders: list.map((f) => ({ path: f.path })), idle: false, condstore: false };
    }
    if (!opts.password) {
      return { ok: false, error: L('请填写 Proton 邮箱密码', 'Enter your Proton mailbox password') };
    }

    const login = await protonLogin({
      email: opts.email,
      password: opts.password,
      proxy: opts.proxy,
      hvToken: opts.hvToken,
      hvMethod: opts.hvMethod,
      totp: opts.totp,
      sessionToken: opts.sessionToken,
    });
    if (login.status === 'human_verification') {
      return { ok: false, error: login.error, humanVerification: login.hv };
    }
    if (login.status === 'totp_required') {
      return { ok: false, error: login.error, totpRequired: true };
    }

    // 验证能否解封 OpenPGP 私钥并列出文件夹
    await unlockKeysWithSession(opts.password, login.uid, login.accessToken, opts.proxy, { email: opts.email });
    const list = await listFoldersWithSession(login.uid, login.accessToken, opts.proxy);

    // 暂存已验证通过的会话 10 分钟，用户点「添加」时直接复用，避免二次登录再次触发人机验证
    prunePendingSessions();
    const sessionId = randomUUID();
    pendingSessions.set(sessionId, {
      email: opts.email.trim().toLowerCase(),
      password: opts.password,
      uid: login.uid,
      accessToken: login.accessToken,
      refreshToken: login.refreshToken,
      expiresAt: login.expiresAt,
      createdAt: Date.now(),
    });

    return {
      ok: true,
      proton: true,
      protonSessionId: sessionId,
      folders: list.map((f) => ({ path: f.path })),
      idle: false,
      condstore: false,
    };
  } catch (err) {
    return { ok: false, error: describeProtonError(err) };
  }
}

export function describeProtonError(err: unknown): string {
  if (err instanceof ProtonError) return err.message;
  const e = err as Error & { code?: string; cause?: { code?: string } };
  const code = e?.code ?? e?.cause?.code;
  if (e?.name === 'TimeoutError' || code === 'ETIMEDOUT' || code === 'UND_ERR_CONNECT_TIMEOUT') {
    return L('连接 Proton 服务器超时，请检查网络或代理设置', 'Timed out connecting to Proton; check network or proxy');
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return L('无法解析 Proton 服务器地址，请检查网络', 'Could not resolve Proton server address');
  }
  if (code === 'ECONNREFUSED' || code === 'ECONNRESET') {
    return L('连接 Proton 失败，请检查网络或代理', 'Could not connect to Proton; check network or proxy');
  }
  return e?.message || String(err);
}
