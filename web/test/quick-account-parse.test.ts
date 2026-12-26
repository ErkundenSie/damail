import assert from 'node:assert/strict';
import test from 'node:test';
import type { Provider } from '../src/api.ts';
import { parseQuickAccount } from '../src/lib/quickAccountParse.ts';

const PROVIDERS: Provider[] = [
  {
    id: '163',
    name: '网易 163 邮箱',
    imap: { host: 'imap.163.com', port: 993, secure: true },
    smtp: { host: 'smtp.163.com', port: 465, secure: true },
    usernameIsEmail: true,
    secretLabel: '授权码',
    help: '',
    domains: ['163.com'],
  },
  {
    id: 'mailcom',
    name: 'mail.com',
    imap: { host: 'hsp2.mail.com', port: 443, secure: true },
    smtp: { host: '', port: 465, secure: true },
    usernameIsEmail: true,
    secretLabel: '邮箱密码',
    help: '',
    protocol: 'mailcom_mobile',
    domains: ['mail.com', 'email.com'],
  },
  {
    id: 'proton',
    name: 'Proton Mail',
    imap: { host: 'mail-api.proton.me', port: 443, secure: true },
    smtp: { host: '', port: 465, secure: true },
    usernameIsEmail: true,
    secretLabel: '登录密码',
    help: '',
    protocol: 'proton',
    domains: ['proton.me', 'protonmail.com', 'protonmail.ch', 'pm.me'],
  },
  {
    id: 'outlook',
    name: 'Outlook / Hotmail',
    imap: { host: 'outlook.office365.com', port: 993, secure: true },
    smtp: { host: 'smtp.office365.com', port: 587, secure: false },
    usernameIsEmail: true,
    secretLabel: '密码',
    help: '',
    requiresOAuth: true,
    domains: ['outlook.com', 'hotmail.com', 'live.com', 'msn.com'],
  },
];

test('parses mail.com email----password format into mailcom_mobile', () => {
  const res = parseQuickAccount('Alice@mail.com----MyPass#123', PROVIDERS);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.email, 'alice@mail.com');
  assert.equal(res.data.password, 'MyPass#123');
  assert.equal(res.data.providerId, 'mailcom');
  assert.equal(res.data.protocol, 'mailcom_mobile');
});

test('parses email.com into mailcom_mobile', () => {
  const res = parseQuickAccount('bob@email.com----secret99', PROVIDERS);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.providerId, 'mailcom');
  assert.equal(res.data.protocol, 'mailcom_mobile');
});

test('parses Microsoft Graph 4-part format (client_id then refresh_token)', () => {
  const cid = '9e5f94bc-e8a4-4e73-b8be-63364c29d753';
  const rt = 'M.C515_BAY.0.U.-testRefreshToken';
  const res = parseQuickAccount(`user@outlook.com----pass123----${cid}----${rt}`, PROVIDERS);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.protocol, 'graph');
  assert.equal(res.data.providerId, 'outlook');
  assert.equal(res.data.oauthClientId, cid);
  assert.equal(res.data.oauthRefreshToken, rt);
});

test('parses Microsoft Graph 4-part format even when refresh_token comes before client_id', () => {
  const cid = '9e5f94bc-e8a4-4e73-b8be-63364c29d753';
  const rt = 'M.C515_BAY.0.U.-testRefreshToken';
  const res = parseQuickAccount(`user@hotmail.com----pass123----${rt}----${cid}`, PROVIDERS);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.oauthClientId, cid);
  assert.equal(res.data.oauthRefreshToken, rt);
});

test('parses exported 4-part OAuth line when password segment is empty', () => {
  const cid = '9e5f94bc-e8a4-4e73-b8be-63364c29d753';
  const rt = 'M.C515_BAY.0.U.-exportedRefreshToken';
  const res = parseQuickAccount(`user@outlook.com--------${cid}----${rt}`, PROVIDERS);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.email, 'user@outlook.com');
  assert.equal(res.data.password, '');
  assert.equal(res.data.oauthClientId, cid);
  assert.equal(res.data.oauthRefreshToken, rt);
});

test('parses extra international IMAP presets like gmx.de and inbox.lv', () => {
  const gmx = parseQuickAccount('foo@gmx.de----pw1', PROVIDERS);
  assert.equal(gmx.ok, true);
  if (gmx.ok) {
    assert.equal(gmx.data.protocol, 'imap');
    assert.equal(gmx.data.imapHost, 'imap.gmx.net');
    assert.equal(gmx.data.imapPort, 993);
  }
  const inbox = parseQuickAccount('bar@inbox.lv----pw2', PROVIDERS);
  assert.equal(inbox.ok, true);
  if (inbox.ok) {
    assert.equal(inbox.data.imapHost, 'mail.inbox.lv');
  }
});

test('parses proton.me with triple-dash delimiter into proton protocol', () => {
  const res = parseQuickAccount('user@proton.me---ExamplePass!#123', PROVIDERS);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.email, 'user@proton.me');
  assert.equal(res.data.password, 'ExamplePass!#123');
  assert.equal(res.data.providerId, 'proton');
  assert.equal(res.data.protocol, 'proton');
});

test('rejects invalid input formats', () => {
  assert.deepEqual(parseQuickAccount('', PROVIDERS), { ok: false, reason: 'empty' });
  assert.deepEqual(parseQuickAccount('just-an-email@mail.com', PROVIDERS), { ok: false, reason: 'format' });
  assert.deepEqual(parseQuickAccount('not-an-email----pass', PROVIDERS), { ok: false, reason: 'email' });
  assert.deepEqual(parseQuickAccount('a@mail.com----', PROVIDERS), { ok: false, reason: 'password' });
});
