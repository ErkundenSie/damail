import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { Browser, PASSWORD, setup, type Env } from './helpers.js';

let env: Env;
let web: Browser;

async function login(username: string) {
  const browser = new Browser(env.base);
  const res = await browser.request('/api/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password: PASSWORD }),
  });
  assert.equal(res.status, 200);
  return browser;
}

before(async () => {
  env = await setup();
  web = await login('alice');
});

after(async () => {
  await env?.close();
});

const exportUrl = '/api/admin/accounts/export';
const headers = { 'content-type': 'application/json', 'x-damail': '1' };

describe('账户导出接口', () => {
  test('只有带防跨站头的网页登录会话可以导出', async () => {
    const anon = new Browser(env.base);
    assert.equal((await anon.request(exportUrl, { method: 'POST', headers, body: '{}' })).status, 401);
    assert.equal(
      (await anon.request(exportUrl, { method: 'POST', headers: { ...headers, authorization: `Bearer ${env.apiKey.value}` }, body: '{}' })).status,
      401,
    );
    assert.equal((await web.request(exportUrl, { method: 'POST', body: '{}' })).status, 403);
  });

  test('按各协议格式导出全部或指定账号，且带 no-store', async () => {
    const { eq } = await import('drizzle-orm');
    const { encryptSecret } = await import('../src/lib/crypto.js');
    const { encodeMailcomSecret } = await import('../src/sync/mailcom.js');
    const { encodeProtonSecret } = await import('../src/sync/proton.js');
    const { encodeDirectGraphSecret, saveOAuthConfig } = await import('../src/services/oauth.js');

    await env.db.update(env.schema.accounts).set({ secretEnc: encryptSecret('work-imap-pass') }).where(eq(env.schema.accounts.id, env.accounts.work.id));
    await env.db.update(env.schema.accounts).set({ secretEnc: encryptSecret('home-imap-pass') }).where(eq(env.schema.accounts.id, env.accounts.home.id));
    await saveOAuthConfig('microsoft', { clientId: 'global-ms-client-id', clientSecret: 'global-secret' });

    const [mailcomAcc] = await env.db
      .insert(env.schema.accounts)
      .values({
        name: 'mc@mail.com',
        email: 'mc@mail.com',
        provider: 'mailcom',
        protocol: 'mailcom_mobile',
        imapHost: 'hsp2.mail.com',
        imapPort: 443,
        imapSecure: true,
        username: 'mc@mail.com',
        authType: 'password',
        secretEnc: encodeMailcomSecret({ password: 'mc-pass-123' }),
        enabled: false,
      })
      .returning();

    const [protonAcc] = await env.db
      .insert(env.schema.accounts)
      .values({
        name: 'p@proton.me',
        email: 'p@proton.me',
        provider: 'proton',
        protocol: 'proton',
        imapHost: 'mail-api.proton.me',
        imapPort: 443,
        imapSecure: true,
        username: 'p@proton.me',
        authType: 'password',
        secretEnc: encodeProtonSecret({ password: 'proton-pass!#' }),
        enabled: false,
      })
      .returning();

    const [directWithPass] = await env.db
      .insert(env.schema.accounts)
      .values({
        name: 'ms1@outlook.com',
        email: 'ms1@outlook.com',
        provider: 'outlook',
        protocol: 'outlook_rest',
        imapHost: 'outlook.office365.com',
        imapPort: 993,
        imapSecure: true,
        username: 'ms1@outlook.com',
        authType: 'oauth2',
        secretEnc: encodeDirectGraphSecret({
          clientId: '9e5f94bc-e8a4-4e73-b8be-63364c29d753',
          refreshToken: 'M.NEW_ROTATED_RT_1',
          password: 'ms-orig-password',
        }),
        enabled: false,
      })
      .returning();

    const [directNoPass] = await env.db
      .insert(env.schema.accounts)
      .values({
        name: 'ms2@hotmail.com',
        email: 'ms2@hotmail.com',
        provider: 'outlook',
        protocol: 'graph',
        imapHost: 'outlook.office365.com',
        imapPort: 993,
        imapSecure: true,
        username: 'ms2@hotmail.com',
        authType: 'oauth2',
        secretEnc: encryptSecret(JSON.stringify({ refreshToken: 'M.BROWSER_RT_2', accessToken: 'at', expiresAt: 0 })),
        enabled: false,
      })
      .returning();

    const res = await web.request(exportUrl, { method: 'POST', headers, body: '{}' });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const data = (await res.json()) as {
      items: Array<{ id: number; email: string; hasPassword: boolean; line: string }>;
      text: string;
    };

    const byId = new Map(data.items.map((x) => [x.id, x]));
    assert.equal(byId.get(env.accounts.work.id)?.line, `${env.accounts.work.email}----work-imap-pass`);
    assert.equal(byId.get(env.accounts.home.id)?.line, `${env.accounts.home.email}----home-imap-pass`);
    assert.equal(byId.get(mailcomAcc!.id)?.line, 'mc@mail.com----mc-pass-123');
    assert.equal(byId.get(protonAcc!.id)?.line, 'p@proton.me----proton-pass!#');
    assert.equal(byId.get(directWithPass!.id)?.hasPassword, true);
    assert.equal(
      byId.get(directWithPass!.id)?.line,
      'ms1@outlook.com----ms-orig-password----9e5f94bc-e8a4-4e73-b8be-63364c29d753----M.NEW_ROTATED_RT_1',
    );
    assert.equal(byId.get(directNoPass!.id)?.hasPassword, false);
    assert.equal(byId.get(directNoPass!.id)?.line, 'ms2@hotmail.com--------global-ms-client-id----M.BROWSER_RT_2');
    assert.equal(data.text, data.items.map((x) => x.line).join('\n'));

    // 支持按 ids 导出单条或子集
    const subsetRes = await web.request(exportUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({ ids: [directWithPass!.id, mailcomAcc!.id] }),
    });
    assert.equal(subsetRes.status, 200);
    const subset = (await subsetRes.json()) as { items: Array<{ id: number }>; text: string };
    assert.equal(subset.items.length, 2);
    assert.ok(subset.text.includes('mc@mail.com----mc-pass-123'));
    assert.ok(subset.text.includes('ms1@outlook.com----ms-orig-password----9e5f94bc-e8a4-4e73-b8be-63364c29d753----M.NEW_ROTATED_RT_1'));
  });
});
