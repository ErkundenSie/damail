import { randomBytes } from 'node:crypto';

export type MimeAttachmentPart = {
  filename: string;
  contentType: string;
  content: Buffer;
  contentId?: string | null;
  inline?: boolean;
};

export function encodeMimeHeaderWord(value: string): string {
  const clean = value.replace(/[\r\n]+/g, ' ').trim();
  if (!clean) return '';
  if (/^[\x20-\x7e]*$/.test(clean)) return clean;
  return `=?UTF-8?B?${Buffer.from(clean, 'utf8').toString('base64')}?=`;
}

export function wrapBase64Lines(b64: string): string {
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 76) lines.push(b64.slice(i, i + 76));
  return lines.join('\r\n');
}

function encodeRfc5987(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function sanitizeParamName(name: string): string {
  return name.replace(/[\r\n"\\]+/g, '_').trim() || 'attachment';
}

function formatContentType(ct?: string | null): string {
  const clean = (ct ?? '').split(';')[0]?.trim();
  return clean && /^[\w.+-]+\/[\w.+-]+$/.test(clean) ? clean : 'application/octet-stream';
}

const PASSTHROUGH_HEADERS: Record<string, string> = {
  'authentication-results': 'Authentication-Results',
  'arc-authentication-results': 'ARC-Authentication-Results',
  'return-path': 'Return-Path',
  'reply-to': 'Reply-To',
  'in-reply-to': 'In-Reply-To',
  references: 'References',
  'list-id': 'List-Id',
  'list-unsubscribe': 'List-Unsubscribe',
  'list-unsubscribe-post': 'List-Unsubscribe-Post',
};

function sanitizeHeaderValue(value: string): string {
  return value.replace(/\r?\n[ \t]+/g, ' ').replace(/[\r\n]+/g, ' ').trim();
}

/** 从 Header 键值表（如 mail.com /Mail/{id}/Header）提取安全/线索/退订相关原始头 */
export function extractPassthroughHeadersFromMap(raw: Record<string, unknown> | null | undefined): string[] {
  if (!raw || typeof raw !== 'object') return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(raw)) {
    const canonical = PASSTHROUGH_HEADERS[k.trim().toLowerCase()];
    if (!canonical) continue;
    const list = Array.isArray(v) ? v : typeof v === 'string' ? [v] : [];
    for (const item of list) {
      if (typeof item !== 'string') continue;
      const clean = sanitizeHeaderValue(item);
      if (clean) out.push(`${canonical}: ${clean}`);
    }
  }
  return out;
}

/** 从 Header Name/Value 数组（如 Outlook REST InternetMessageHeaders）提取原始头 */
export function extractPassthroughHeadersFromPairs(
  pairs: Array<{ Name?: string; Value?: string }> | null | undefined,
): string[] {
  if (!Array.isArray(pairs)) return [];
  const out: string[] = [];
  for (const p of pairs) {
    if (!p?.Name || typeof p.Value !== 'string') continue;
    const canonical = PASSTHROUGH_HEADERS[p.Name.trim().toLowerCase()];
    if (!canonical) continue;
    let clean = sanitizeHeaderValue(p.Value);
    if (!clean) continue;
    // 微软 Exchange 的 Authentication-Results 常省略开头的 authserv-id（直接以 spf= 开头），补齐后便于 parseAuthResults 识别全部字段
    if (canonical === 'Authentication-Results' && /^(spf|dkim|dmarc|compauth)=/i.test(clean)) {
      clean = `outlook.com; ${clean}`;
    }
    out.push(`${canonical}: ${clean}`);
  }
  return out;
}

/** 从原始 RFC822 头部文本块（如 Proton detail.Header）提取原始头，保留自顶向下顺序 */
export function extractPassthroughHeadersFromRaw(rawHeaderBlock: string | null | undefined): string[] {
  if (!rawHeaderBlock) return [];
  const unfolded = rawHeaderBlock.replace(/\r?\n[ \t]+/g, ' ');
  const out: string[] = [];
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const canonical = PASSTHROUGH_HEADERS[line.slice(0, idx).trim().toLowerCase()];
    if (!canonical) continue;
    const clean = sanitizeHeaderValue(line.slice(idx + 1));
    if (clean) out.push(`${canonical}: ${clean}`);
  }
  return out;
}

/**
 * 组装标准 RFC822 邮件原件（无附件时单段 base64，有附件时 multipart/mixed），
 * 便于 mailparser 统一解析正文、内联图片与附件下载。
 */
export function buildRfc822Message(input: {
  headers: string[];
  body: string;
  isHtml: boolean;
  attachments?: MimeAttachmentPart[];
}): Buffer {
  const baseHeaders = [...input.headers, 'MIME-Version: 1.0'];
  const bodyType = `${input.isHtml ? 'text/html' : 'text/plain'}; charset=utf-8`;
  const encodedBody = wrapBase64Lines(Buffer.from(input.body, 'utf8').toString('base64'));
  const attachments = (input.attachments ?? []).filter((a) => a.content.length > 0);

  if (!attachments.length) {
    return Buffer.from(
      `${[...baseHeaders, `Content-Type: ${bodyType}`, 'Content-Transfer-Encoding: base64'].join('\r\n')}\r\n\r\n${encodedBody}\r\n`,
      'utf8',
    );
  }

  const boundary = `----=_DaMail_${randomBytes(12).toString('hex')}`;
  const chunks: string[] = [
    [...baseHeaders, `Content-Type: multipart/mixed; boundary="${boundary}"`].join('\r\n'),
    '',
    `--${boundary}`,
    `Content-Type: ${bodyType}`,
    'Content-Transfer-Encoding: base64',
    '',
    encodedBody,
  ];

  for (const att of attachments) {
    const filename = sanitizeParamName(att.filename);
    const asciiOrEncoded = /^[\x20-\x7e]+$/.test(filename) ? filename : encodeMimeHeaderWord(filename);
    const rfc5987 = encodeRfc5987(filename);
    const ct = formatContentType(att.contentType);
    const disposition = att.inline ? 'inline' : 'attachment';
    const partHeaders: string[] = [
      `--${boundary}`,
      `Content-Type: ${ct}; name="${asciiOrEncoded}"`,
      `Content-Disposition: ${disposition}; filename="${asciiOrEncoded}"; filename*=UTF-8''${rfc5987}`,
      'Content-Transfer-Encoding: base64',
    ];
    if (att.contentId) {
      const cleanCid = att.contentId.trim().replace(/^<|>$/g, '').replace(/[\r\n<>]+/g, '');
      if (cleanCid) partHeaders.push(`Content-ID: <${cleanCid}>`);
    }
    chunks.push(partHeaders.join('\r\n'), '', wrapBase64Lines(att.content.toString('base64')));
  }

  chunks.push(`--${boundary}--`, '');
  return Buffer.from(chunks.join('\r\n'), 'utf8');
}
