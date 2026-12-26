import type { Provider } from '../api';

export type ServerPreset = {
  label: string;
  imap: { host: string; port: number; secure: boolean };
  smtp: { host: string; port: number; secure: boolean };
  domains: string[];
};

/** 额外常见国际邮箱 IMAP/SMTP 域名映射（配合快捷格式粘贴自动填充） */
const EXTRA_IMAP_PRESETS: ServerPreset[] = [
  {
    label: 'Inbox.lv',
    imap: { host: 'mail.inbox.lv', port: 993, secure: true },
    smtp: { host: 'mail.inbox.lv', port: 465, secure: true },
    domains: ['inbox.lv', 'inbox.lt', 'inbox.ee'],
  },
  {
    label: 'GMX 德国版',
    imap: { host: 'imap.gmx.net', port: 993, secure: true },
    smtp: { host: 'mail.gmx.net', port: 465, secure: true },
    domains: ['gmx.de', 'gmx.net', 'gmx.at', 'gmx.ch'],
  },
  {
    label: 'GMX 国际版',
    imap: { host: 'imap.gmx.com', port: 993, secure: true },
    smtp: { host: 'mail.gmx.com', port: 465, secure: true },
    domains: ['gmx.com', 'gmx.us'],
  },
  {
    label: 'Zoho Mail',
    imap: { host: 'imap.zoho.com', port: 993, secure: true },
    smtp: { host: 'smtp.zoho.com', port: 465, secure: true },
    domains: ['zoho.com', 'zohomail.com'],
  },
  {
    label: 'Zoho Mail EU',
    imap: { host: 'imap.zoho.eu', port: 993, secure: true },
    smtp: { host: 'smtp.zoho.eu', port: 465, secure: true },
    domains: ['zoho.eu'],
  },
  {
    label: 'Zoho Mail CN',
    imap: { host: 'imap.zoho.com.cn', port: 993, secure: true },
    smtp: { host: 'smtp.zoho.com.cn', port: 465, secure: true },
    domains: ['zoho.com.cn'],
  },
  {
    label: 'Onet Poczta',
    imap: { host: 'imap.poczta.onet.pl', port: 993, secure: true },
    smtp: { host: 'smtp.poczta.onet.pl', port: 465, secure: true },
    domains: ['onet.pl', 'op.pl', 'onet.eu', 'vp.pl', 'poczta.onet.pl'],
  },
  {
    label: 'Yahoo Mail',
    imap: { host: 'imap.mail.yahoo.com', port: 993, secure: true },
    smtp: { host: 'smtp.mail.yahoo.com', port: 465, secure: true },
    domains: ['yahoo.com', 'ymail.com', 'rocketmail.com'],
  },
  {
    label: 'AOL Mail',
    imap: { host: 'imap.aol.com', port: 993, secure: true },
    smtp: { host: 'smtp.aol.com', port: 465, secure: true },
    domains: ['aol.com'],
  },
  {
    label: 'Yandex Mail',
    imap: { host: 'imap.yandex.com', port: 993, secure: true },
    smtp: { host: 'smtp.yandex.com', port: 465, secure: true },
    domains: ['yandex.ru', 'yandex.com', 'ya.ru'],
  },
  {
    label: 'Mail.ru',
    imap: { host: 'imap.mail.ru', port: 993, secure: true },
    smtp: { host: 'smtp.mail.ru', port: 465, secure: true },
    domains: ['mail.ru', 'inbox.ru', 'list.ru', 'bk.ru'],
  },
  {
    label: 'Rambler',
    imap: { host: 'imap.rambler.ru', port: 993, secure: true },
    smtp: { host: 'smtp.rambler.ru', port: 465, secure: true },
    domains: ['rambler.ru', 'lenta.ru', 'autorambler.ru', 'myrambler.ru', 'ro.ru'],
  },
  {
    label: 'Seznam Email',
    imap: { host: 'imap.seznam.cz', port: 993, secure: true },
    smtp: { host: 'smtp.seznam.cz', port: 465, secure: true },
    domains: ['seznam.cz', 'email.cz', 'post.cz'],
  },
  {
    label: 'Fastmail',
    imap: { host: 'imap.fastmail.com', port: 993, secure: true },
    smtp: { host: 'smtp.fastmail.com', port: 465, secure: true },
    domains: ['fastmail.com', 'fastmail.fm', 'fastmail.net', 'fastmail.org'],
  },
  {
    label: 'mailbox.org',
    imap: { host: 'imap.mailbox.org', port: 993, secure: true },
    smtp: { host: 'smtp.mailbox.org', port: 465, secure: true },
    domains: ['mailbox.org'],
  },
  {
    label: 'Posteo',
    imap: { host: 'posteo.de', port: 993, secure: true },
    smtp: { host: 'posteo.de', port: 465, secure: true },
    domains: ['posteo.de', 'posteo.net', 'posteo.org', 'posteo.eu'],
  },
  {
    label: 'Runbox',
    imap: { host: 'mail.runbox.com', port: 993, secure: true },
    smtp: { host: 'mail.runbox.com', port: 465, secure: true },
    domains: ['runbox.com'],
  },
  {
    label: 'Hushmail',
    imap: { host: 'imap.hushmail.com', port: 993, secure: true },
    smtp: { host: 'smtp.hushmail.com', port: 465, secure: true },
    domains: ['hushmail.com', 'hush.com', 'hush.ai'],
  },
];

const EMAIL_RE = /^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type ParsedQuickAccount = {
  email: string;
  password: string;
  providerId: string;
  providerLabel: string;
  protocol: 'imap' | 'graph' | 'outlook_rest' | 'mailcom_mobile' | 'proton';
  imapHost: string;
  imapPort: number;
  imapSecure: boolean;
  smtpHost: string;
  smtpPort: number;
  smtpSecure: boolean;
  oauthClientId?: string;
  oauthRefreshToken?: string;
};

export function findExtraImapPreset(domain: string): ServerPreset | undefined {
  const d = domain.toLowerCase();
  return EXTRA_IMAP_PRESETS.find((p) => p.domains.includes(d));
}

function splitQuickLine(raw: string): string[] | null {
  const line = raw.trim().replace(/^\ufeff/, '');
  if (!line) return null;
  if (line.includes('----')) {
    return line.split('----').map((s) => s.trim());
  }
  if (line.includes('---')) {
    return line.split('---').map((s) => s.trim());
  }
  if (line.includes('\t')) {
    const parts = line.split('\t').map((s) => s.trim());
    if (parts.length >= 2) return parts;
  }
  const colonIdx = line.indexOf(':');
  if (colonIdx > 0 && line.slice(0, colonIdx).includes('@')) {
    return [line.slice(0, colonIdx).trim(), line.slice(colonIdx + 1).trim()];
  }
  return null;
}

function orderClientAndRefresh(a: string, b: string): [string, string] {
  if (UUID_RE.test(a) && !UUID_RE.test(b)) return [a, b];
  if (UUID_RE.test(b) && !UUID_RE.test(a)) return [b, a];
  return [a, b];
}

/**
 * 解析单条快捷格式：
 * - 邮箱地址----邮箱密码（支持 mail.com 及所有 IMAP 邮箱）
 * - 邮箱----密码----client_id----refresh_token（Microsoft Graph 令牌直连）
 */
export function parseQuickAccount(
  raw: string,
  providers: Provider[],
): { ok: true; data: ParsedQuickAccount } | { ok: false; reason: 'empty' | 'format' | 'email' | 'password' } {
  const firstLine = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);
  if (!firstLine) return { ok: false, reason: 'empty' };

  const parts = splitQuickLine(firstLine);
  if (!parts || parts.length < 2) return { ok: false, reason: 'format' };

  const email = parts[0]!.toLowerCase();
  const password = parts[1] ?? '';
  if (!EMAIL_RE.test(email)) return { ok: false, reason: 'email' };

  const domain = email.split('@')[1]!.toLowerCase();

  // 4 段格式：Microsoft Graph（邮箱----密码----client_id----refresh_token 或后两段互换）
  if (parts.length >= 4 && parts[2] && parts[3]) {
    const [clientId, refreshToken] = orderClientAndRefresh(parts[2], parts[3]);
    return {
      ok: true,
      data: {
        email,
        password,
        providerId: 'outlook',
        providerLabel: 'Microsoft Graph',
        protocol: 'graph',
        imapHost: 'outlook.office365.com',
        imapPort: 993,
        imapSecure: true,
        smtpHost: 'smtp.office365.com',
        smtpPort: 587,
        smtpSecure: false,
        oauthClientId: clientId,
        oauthRefreshToken: refreshToken,
      },
    };
  }

  if (!password) return { ok: false, reason: 'password' };

  // 1. 优先匹配内置服务商（包含 mail.com / QQ / 163 / 126 / Gmail / iCloud / 阿里 等）
  const builtin = providers.find((p) => !p.requiresOAuth && p.domains.includes(domain));
  if (builtin) {
    return {
      ok: true,
      data: {
        email,
        password,
        providerId: builtin.id,
        providerLabel: builtin.name,
        protocol: builtin.protocol ?? 'imap',
        imapHost: builtin.imap.host,
        imapPort: builtin.imap.port,
        imapSecure: builtin.imap.secure,
        smtpHost: builtin.smtp.host,
        smtpPort: builtin.smtp.port,
        smtpSecure: builtin.smtp.secure,
      },
    };
  }

  // 2. 匹配常见国际邮箱预设（GMX / Zoho / Yahoo / Inbox.lv / Mail.ru / Fastmail 等）
  const extra = findExtraImapPreset(domain);
  if (extra) {
    return {
      ok: true,
      data: {
        email,
        password,
        providerId: 'custom',
        providerLabel: extra.label,
        protocol: 'imap',
        imapHost: extra.imap.host,
        imapPort: extra.imap.port,
        imapSecure: extra.imap.secure,
        smtpHost: extra.smtp.host,
        smtpPort: extra.smtp.port,
        smtpSecure: extra.smtp.secure,
      },
    };
  }

  // 3. 其余自定义域名：填入邮箱和密码，切到其他 IMAP 供手动补全服务器
  return {
    ok: true,
    data: {
      email,
      password,
      providerId: 'custom',
      providerLabel: 'IMAP',
      protocol: 'imap',
      imapHost: '',
      imapPort: 993,
      imapSecure: true,
      smtpHost: '',
      smtpPort: 465,
      smtpSecure: true,
    },
  };
}
