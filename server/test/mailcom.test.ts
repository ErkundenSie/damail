import assert from 'node:assert/strict';
import test from 'node:test';
import { simpleParser } from 'mailparser';
import { headerBlock } from '../src/lib/list-headers.js';
import {
  extractPassthroughHeadersFromMap,
  extractPassthroughHeadersFromPairs,
  extractPassthroughHeadersFromRaw,
} from '../src/lib/mime-build.js';
import { parseAuthResults } from '../src/lib/phishing.js';
import {
  buildMailcomMimeSource,
  decodeMailcomSecret,
  encodeMailcomSecret,
  formatMailcomFolderUri,
  formatMailcomMailUri,
  parseMailcomBatchUpdateResult,
  parseMailcomSubmissionEvent,
} from '../src/sync/mailcom.js';
import { buildOutlookRestMimeSource } from '../src/sync/outlook-rest.js';

test('encodeMailcomSecret / decodeMailcomSecret roundtrip', () => {
  const enc = encodeMailcomSecret({ password: 'p@ss', refreshToken: 'rt_123', accessToken: 'at_456', expiresAt: 123456789 });
  const dec = decodeMailcomSecret(enc);
  assert.equal(dec.password, 'p@ss');
  assert.equal(dec.refreshToken, 'rt_123');
  assert.equal(dec.accessToken, 'at_456');
  assert.equal(dec.expiresAt, 123456789);
});

test('buildMailcomMimeSource produces valid RFC822 MIME parsed cleanly by mailparser', async () => {
  const source = buildMailcomMimeSource(
    'demo@mail.com',
    {
      remoteId: 'abc123',
      messageId: null,
      subject: '您的验证码：482910',
      from: '"OpenAI 通知" <noreply@openai.com>',
      to: 'demo@mail.com',
      cc: null,
      receivedAt: new Date('2026-12-24T12:00:00Z'),
      seen: false,
      flagged: false,
      answered: false,
      snippet: '验证码 482910',
    },
    '<html><body><p>验证码为 <b>482910</b>，10 分钟内有效。</p></body></html>',
    true,
  );
  const parsed = await simpleParser(source);
  assert.equal(parsed.subject, '您的验证码：482910');
  assert.equal(parsed.from?.value[0]?.address, 'noreply@openai.com');
  assert.equal(parsed.from?.value[0]?.name, 'OpenAI 通知');
  assert.equal(parsed.messageId, '<mailcom-abc123@mail.com>');
  assert.ok(String(parsed.html).includes('482910'));
});

test('buildMailcomMimeSource passes through existing RFC822 content', () => {
  const raw = 'From: a@b.com\r\nSubject: Hi\r\nContent-Type: text/plain\r\n\r\nHello';
  const source = buildMailcomMimeSource(
    'demo@mail.com',
    { remoteId: 'r1', messageId: null, subject: '', from: null, to: null, cc: null, receivedAt: null, seen: true, flagged: false, answered: false, snippet: null },
    raw,
    false,
  );
  assert.equal(source.toString('utf8'), raw);
});

test('parseMailcomSubmissionEvent parses success SSE and extracts Message-ID', () => {
  const sse =
    'id: 1\r\nevent: success\r\ndata: ../uas-123/Mailsubmission/-1/%3Ctrinity-abc%40mail.com%3E\r\n';
  const res = parseMailcomSubmissionEvent(sse);
  assert.deepEqual(res, { ok: true, messageId: '<trinity-abc@mail.com>' });
});

test('parseMailcomSubmissionEvent reports error SSE', () => {
  const res = parseMailcomSubmissionEvent('id: 1\nevent: error\ndata: quota exceeded\n');
  assert.equal(res.ok, false);
});

test('formatMailcomMailUri / formatMailcomFolderUri normalize bare IDs and URIs', () => {
  assert.equal(formatMailcomMailUri('1798126556106595256'), '../../Mail/1798126556106595256');
  assert.equal(formatMailcomMailUri('../../Mail/1798126556106595256'), '../../Mail/1798126556106595256');
  assert.equal(formatMailcomFolderUri('1758047952604230740'), '/Folder/1758047952604230740');
  assert.equal(formatMailcomFolderUri('/Folder/1758047952604230740'), '/Folder/1758047952604230740');
});

test('parseMailcomBatchUpdateResult handles success, partial failure, and total failure', () => {
  const allOk = parseMailcomBatchUpdateResult(['m1', 'm2'], {
    m1: { status: 204, detail: 'SUCCESS' },
    m2: { status: 204, detail: 'SUCCESS' },
  });
  assert.deepEqual(allOk, { succeeded: ['m1', 'm2'], firstError: null });

  const partial = parseMailcomBatchUpdateResult(['m1', 'm2'], {
    m1: { status: 204, detail: 'SUCCESS' },
    m2: { status: 404, detail: 'NOT_FOUND' },
  });
  assert.deepEqual(partial, { succeeded: ['m1'], firstError: '404 NOT_FOUND' });

  const allFail = parseMailcomBatchUpdateResult(['m1'], {
    m1: { status: 400, detail: 'INVALID_URI' },
  });
  assert.deepEqual(allFail, { succeeded: [], firstError: '400 INVALID_URI' });
});

test('buildMailcomMimeSource embeds attachments and inline images parsed by mailparser', async () => {
  const pdfBytes = Buffer.from('%PDF-1.4 demo content');
  const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]);
  const source = buildMailcomMimeSource(
    'demo@mail.com',
    {
      remoteId: 'att-msg-1',
      messageId: '<att-1@mail.com>',
      subject: '带附件测试',
      from: 'sender@example.com',
      to: 'demo@mail.com',
      cc: null,
      receivedAt: new Date('2026-12-25T10:00:00Z'),
      seen: false,
      flagged: false,
      answered: false,
      snippet: null,
    },
    '<p>请查收附件</p><img src="cid:logo1">',
    true,
    [
      { filename: '发票2026.pdf', contentType: 'application/pdf', content: pdfBytes, inline: false },
      { filename: 'logo.png', contentType: 'image/png', content: pngBytes, inline: true, contentId: '<logo1>' },
    ],
  );
  const parsed = await simpleParser(source);
  assert.ok(String(parsed.html).includes('请查收附件'));
  assert.equal(parsed.attachments.length, 2);
  assert.equal(parsed.attachments[0]?.filename, '发票2026.pdf');
  assert.equal(parsed.attachments[0]?.contentType, 'application/pdf');
  assert.deepEqual(parsed.attachments[0]?.content, pdfBytes);
  assert.equal(parsed.attachments[1]?.cid, 'logo1');
  assert.deepEqual(parsed.attachments[1]?.content, pngBytes);
});

test('buildOutlookRestMimeSource embeds attachments parsed by mailparser', async () => {
  const txtBytes = Buffer.from('hello outlook attachment', 'utf8');
  const source = buildOutlookRestMimeSource(
    'user@outlook.com',
    {
      Id: 'AAMk-1',
      Subject: 'Outlook 附件测试',
      From: { EmailAddress: { Name: 'Alice', Address: 'alice@example.com' } },
      ToRecipients: [{ EmailAddress: { Address: 'user@outlook.com' } }],
      ReceivedDateTime: '2026-12-25T12:00:00Z',
      Body: { ContentType: 'HTML', Content: '<p>正文</p>' },
      HasAttachments: true,
    },
    [{ filename: 'report.txt', contentType: 'text/plain', content: txtBytes }],
  );
  const parsed = await simpleParser(source);
  assert.equal(parsed.subject, 'Outlook 附件测试');
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0]?.filename, 'report.txt');
  assert.deepEqual(parsed.attachments[0]?.content, txtBytes);
});

test('passthrough headers preserve Authentication-Results for phishing SPF/DKIM/DMARC checks', () => {
  const mcHeaders = extractPassthroughHeadersFromMap({
    'Authentication-Results': ['mail.com; spf=fail smtp.mailfrom=evil.test; dkim=none; dmarc=fail'],
    'Reply-To': ['spoof@evil.test\r\nBcc: injected@evil.test'],
    'X-Ignored': ['nope'],
  });
  const mcSource = buildMailcomMimeSource(
    'demo@mail.com',
    {
      remoteId: 'hdr-1',
      messageId: '<hdr-1@mail.com>',
      subject: 'Auth check',
      from: 'bank@example.com',
      to: 'demo@mail.com',
      cc: null,
      receivedAt: new Date('2026-12-26T00:00:00Z'),
      seen: false,
      flagged: false,
      answered: false,
      snippet: null,
    },
    '<p>hi</p>',
    true,
    undefined,
    mcHeaders,
  );
  const mcAuth = parseAuthResults(headerBlock(mcSource));
  assert.equal(mcAuth?.spf, 'fail');
  assert.equal(mcAuth?.dmarc, 'fail');
  assert.ok(!mcSource.toString('utf8').includes('\r\nBcc: injected@evil.test'));

  const olHeaders = extractPassthroughHeadersFromPairs([
    { Name: 'Authentication-Results', Value: 'spf=pass (sender IP is 1.2.3.4); dkim=pass; dmarc=pass' },
    { Name: 'List-Unsubscribe', Value: '<https://example.com/unsub>' },
  ]);
  const olSource = buildOutlookRestMimeSource(
    'u@outlook.com',
    { Id: 'm-hdr', Subject: 'OK', Body: { ContentType: 'Text', Content: 'ok' } },
    undefined,
    olHeaders,
  );
  const olAuth = parseAuthResults(headerBlock(olSource));
  assert.equal(olAuth?.spf, 'pass');
  assert.equal(olAuth?.dkim, 'pass');
  assert.equal(olAuth?.dmarc, 'pass');

  const pmHeaders = extractPassthroughHeadersFromRaw(
    'Return-Path: <a@b.com>\r\nAuthentication-Results: mail.protonmail.ch;\r\n\tdmarc=pass (p=none)\r\nAuthentication-Results: mail.protonmail.ch; spf=pass\r\nX-Other: skip\r\n',
  );
  assert.equal(pmHeaders.length, 3);
  const pmAuth = parseAuthResults(pmHeaders.join('\r\n'));
  assert.equal(pmAuth?.dmarc, 'pass');
  assert.equal(pmAuth?.spf, 'pass');
});
