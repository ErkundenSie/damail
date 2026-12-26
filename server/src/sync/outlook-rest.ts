import { eq } from 'drizzle-orm';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { accounts, type Account } from '../db/schema.js';
import { L } from '../i18n/index.js';
import {
  buildRfc822Message,
  encodeMimeHeaderWord,
  extractPassthroughHeadersFromPairs,
  type MimeAttachmentPart,
} from '../lib/mime-build.js';
import { accountCredentials, OAuthRefreshError } from '../services/oauth.js';
import { fetchVia, proxyUrlById } from '../services/proxy.js';

const BASE = 'https://outlook.office.com/api/v2.0';
const MAX_RETRIES = 3;

export class OutlookRestError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'OutlookRestError';
  }
}

export type OutlookRestFolder = {
  Id: string;
  DisplayName: string;
  ChildFolderCount?: number;
  TotalItemCount?: number;
  UnreadItemCount?: number;
};

export type OutlookRestRecipient = {
  EmailAddress?: { Name?: string; Address?: string };
};

export type OutlookRestMessage = {
  Id: string;
  Subject?: string;
  From?: OutlookRestRecipient;
  Sender?: OutlookRestRecipient;
  ToRecipients?: OutlookRestRecipient[];
  CcRecipients?: OutlookRestRecipient[];
  ReceivedDateTime?: string;
  SentDateTime?: string;
  IsRead?: boolean;
  Flag?: { FlagStatus?: string };
  InternetMessageId?: string;
  BodyPreview?: string;
  Body?: { ContentType?: string; Content?: string };
  HasAttachments?: boolean;
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function loadAccount(account: Account | number) {
  if (typeof account !== 'number') return account;
  const row = await db.query.accounts.findFirst({ where: eq(accounts.id, account) });
  if (!row) throw new Error(L('账户不存在', 'Account not found'));
  return row;
}

export async function outlookRestFetch(
  acc: Account | number,
  pathOrUrl: string,
  req: { method?: string; json?: unknown; timeoutMs?: number } = {},
) {
  const account = await loadAccount(acc);
  const proxy = await proxyUrlById(account.proxyId);
  const url = pathOrUrl.startsWith('https://') ? pathOrUrl : `${BASE}${pathOrUrl}`;
  const isSend = (req.method ?? 'GET').toUpperCase() === 'POST' && /\/sendmail\b/i.test(url);
  for (let attempt = 0; ; attempt++) {
    const { accessToken } = await accountCredentials(account);
    if (!accessToken) {
      throw new OutlookRestError(L('该账户缺少有效的微软 OAuth 令牌', 'Missing Microsoft OAuth access token'), 400);
    }
    const headers: Record<string, string> = {
      authorization: `Bearer ${accessToken}`,
      accept: 'application/json',
    };
    let body: string | undefined;
    if (req.json !== undefined) {
      body = JSON.stringify(req.json);
      headers['content-type'] = 'application/json';
    }
    const res = await fetchVia(proxy, url, {
      method: req.method ?? 'GET',
      headers,
      body,
      signal: AbortSignal.timeout(req.timeoutMs ?? 60_000),
    });
    const retryable = isSend ? res.status === 429 : [429, 502, 503, 504].includes(res.status);
    if (retryable && attempt < MAX_RETRIES) {
      await res.arrayBuffer().catch(() => {});
      await sleep(Math.min(Number(res.headers.get('retry-after')) || 2 ** attempt * 5, 60) * 1000);
      continue;
    }
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as { error?: { code?: string; message?: string } };
      const errText = `${data.error?.code ?? ''} ${data.error?.message ?? ''}`;
      const isTransientBackend =
        !isSend &&
        res.status >= 500 &&
        /currently on backend|TransientError|ServerBusy|MailboxInTransit|ServiceUnavailable/i.test(errText);
      if (isTransientBackend && attempt < MAX_RETRIES) {
        await sleep(Math.min(Number(res.headers.get('retry-after')) || 2 ** attempt * 5, 60) * 1000);
        continue;
      }
      throw new OutlookRestError(
        data.error?.message || L(`Outlook REST 请求失败（${res.status}）`, `Outlook REST request failed (${res.status})`),
        res.status,
        data.error?.code,
      );
    }
    return res;
  }
}

export async function outlookRestJson<T>(
  account: Account | number,
  pathOrUrl: string,
  req?: { method?: string; json?: unknown; timeoutMs?: number },
): Promise<T> {
  const res = await outlookRestFetch(account, pathOrUrl, req);
  if (res.status === 202 || res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export async function testOutlookRestWithToken(accessToken: string, proxy?: string): Promise<{ folders: { path: string }[] }> {
  const res = await fetchVia(proxy, `${BASE}/me/mailFolders?$top=100`, {
    method: 'GET',
    headers: { authorization: `Bearer ${accessToken}`, accept: 'application/json' },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: { code?: string; message?: string } };
    throw new OutlookRestError(
      data.error?.message || L(`Outlook REST 请求失败（${res.status}）`, `Outlook REST request failed (${res.status})`),
      res.status,
      data.error?.code,
    );
  }
  const page = (await res.json()) as { value?: OutlookRestFolder[] };
  return { folders: (page.value ?? []).map((f) => ({ path: f.DisplayName })) };
}

function formatRecipient(r?: OutlookRestRecipient): string | null {
  const addr = r?.EmailAddress?.Address?.trim();
  if (!addr) return null;
  const name = r?.EmailAddress?.Name?.trim().replace(/[\r\n"]/g, '');
  if (!name || name.toLowerCase() === addr.toLowerCase()) return addr;
  return `${encodeMimeHeaderWord(name)} <${addr}>`;
}

function formatRecipientList(list?: OutlookRestRecipient[]): string | null {
  if (!list?.length) return null;
  const out = list.map(formatRecipient).filter((v): v is string => Boolean(v));
  return out.length ? out.join(', ') : null;
}

type OutlookRestAttachment = {
  '@odata.type'?: string;
  Id?: string;
  Name?: string;
  ContentType?: string;
  Size?: number;
  IsInline?: boolean;
  ContentId?: string;
  ContentBytes?: string;
};

/** 拉取 Outlook REST 邮件的文件附件（跳过超限附件，失败不阻塞正文入库） */
export async function outlookRestListAttachments(account: Account, messageId: string): Promise<MimeAttachmentPart[]> {
  try {
    const page = await outlookRestJson<{ value?: OutlookRestAttachment[] }>(
      account,
      `/me/messages/${encodeURIComponent(messageId)}/attachments?$top=50`,
      { timeoutMs: 60_000 },
    );
    const maxPerAtt = config.maxAttachmentBytes;
    const maxTotal = Math.max(config.maxMessageBytes, maxPerAtt);
    let totalBytes = 0;
    const out: MimeAttachmentPart[] = [];
    for (const att of page.value ?? []) {
      if (!att.ContentBytes) continue;
      if (att.Size && (att.Size > maxPerAtt || totalBytes + att.Size > maxTotal)) continue;
      const buf = Buffer.from(att.ContentBytes, 'base64');
      if (!buf.length || buf.length > maxPerAtt || totalBytes + buf.length > maxTotal) continue;
      totalBytes += buf.length;
      out.push({
        filename: att.Name?.trim() || 'attachment',
        contentType: att.ContentType?.trim() || 'application/octet-stream',
        content: buf,
        contentId: att.ContentId ?? null,
        inline: Boolean(att.IsInline),
      });
    }
    return out;
  } catch (err) {
    if (err instanceof OutlookRestError && err.status === 401) throw err;
    console.warn(`[outlook-rest:${account.id}] 拉取邮件 ${messageId} 附件失败：`, (err as Error).message);
    return [];
  }
}

/** 拉取 Outlook REST 原始邮件头中的安全/线索/退订字段（如 Authentication-Results、Reply-To、List-Unsubscribe） */
export async function outlookRestGetHeaders(account: Account, messageId: string): Promise<string[]> {
  try {
    const detail = await outlookRestJson<{ InternetMessageHeaders?: Array<{ Name?: string; Value?: string }> }>(
      account,
      `/me/messages/${encodeURIComponent(messageId)}?$select=InternetMessageHeaders`,
      { timeoutMs: 30_000 },
    );
    return extractPassthroughHeadersFromPairs(detail?.InternetMessageHeaders);
  } catch (err) {
    if (err instanceof OutlookRestError && err.status === 401) throw err;
    return [];
  }
}

export function buildOutlookRestMimeSource(
  accountEmail: string,
  item: OutlookRestMessage,
  attachments?: MimeAttachmentPart[],
  extraHeaders?: string[],
): Buffer {
  const safeId = item.Id.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64);
  const messageId =
    item.InternetMessageId && /^<[^<>]+>$/.test(item.InternetMessageId.trim())
      ? item.InternetMessageId.trim()
      : `<outlook-${safeId}@outlook.com>`;
  const dateStr = new Date(item.ReceivedDateTime || item.SentDateTime || Date.now()).toUTCString();
  const isHtml = (item.Body?.ContentType ?? '').toLowerCase() === 'html';
  const body = item.Body?.Content ?? item.BodyPreview ?? '';
  const cc = formatRecipientList(item.CcRecipients);

  const headers: string[] = [
    ...(extraHeaders ?? []),
    `Message-ID: ${messageId}`,
    `Date: ${dateStr}`,
    `From: ${formatRecipient(item.From ?? item.Sender) ?? 'unknown@outlook.com'}`,
    `To: ${formatRecipientList(item.ToRecipients) ?? accountEmail}`,
    ...(cc ? [`Cc: ${cc}`] : []),
    `Subject: ${encodeMimeHeaderWord(item.Subject ?? '')}`,
  ];
  return buildRfc822Message({ headers, body, isHtml, attachments });
}

export async function outlookRestSendMail(
  account: Account,
  input: {
    to: Array<{ name?: string; address: string }>;
    cc?: Array<{ name?: string; address: string }>;
    bcc?: Array<{ name?: string; address: string }>;
    subject: string;
    html?: string;
    text?: string;
    attachments?: Array<{ filename: string; contentType: string; content: Buffer }>;
  },
) {
  const mapAddr = (list?: Array<{ name?: string; address: string }>) =>
    (list ?? []).map((a) => ({ EmailAddress: { Address: a.address, ...(a.name ? { Name: a.name } : {}) } }));
  const payload = {
    Message: {
      Subject: input.subject,
      Body: {
        ContentType: input.html ? 'HTML' : 'Text',
        Content: input.html ?? input.text ?? '',
      },
      ToRecipients: mapAddr(input.to),
      ...(input.cc?.length ? { CcRecipients: mapAddr(input.cc) } : {}),
      ...(input.bcc?.length ? { BccRecipients: mapAddr(input.bcc) } : {}),
      ...(input.attachments?.length
        ? {
            Attachments: input.attachments.map((a) => ({
              '@odata.type': '#Microsoft.OutlookServices.FileAttachment',
              Name: a.filename || 'attachment',
              ContentType: a.contentType || 'application/octet-stream',
              ContentBytes: a.content.toString('base64'),
            })),
          }
        : {}),
    },
    SaveToSentItems: true,
  };
  await outlookRestFetch(account, '/me/sendmail', { method: 'POST', json: payload, timeoutMs: 120_000 });
}

export function describeOutlookRestError(err: unknown): string {
  if (err instanceof OAuthRefreshError) return err.message;
  if (err instanceof OutlookRestError) {
    if (err.status === 401) return L('微软授权已失效：请重新导入或刷新令牌', 'Microsoft authorization expired; update the token');
    if (err.status === 403) return L('微软令牌没有访问该接口的权限', 'No permission to access this Outlook REST endpoint');
    return L(`Outlook REST 接口出错：${err.message}`, `Outlook REST error: ${err.message}`);
  }
  const e = err as Error & { code?: string; cause?: { code?: string } };
  const code = e?.code ?? e?.cause?.code;
  if (e?.name === 'TimeoutError' || code === 'ETIMEDOUT' || code === 'UND_ERR_CONNECT_TIMEOUT') {
    return L('连接微软服务器超时，可以在邮箱设置里选择代理', 'Timed out connecting to Microsoft; choose a proxy in settings');
  }
  return e?.message || String(err);
}
