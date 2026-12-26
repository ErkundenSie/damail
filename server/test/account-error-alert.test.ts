/**
 * 账户异常通知去重（sync/status.ts 的 StatusReporter）。只统计排进队列的 notify 任务，不真正投递。
 */
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, test } from 'node:test';
import { and, eq, sql } from 'drizzle-orm';
import { setup, type Env } from './helpers.js';

let env: Env;
let status: typeof import('../src/sync/status.js');
let channelId: number;

before(async () => {
  env = await setup();
  status = await import('../src/sync/status.js');
  const { encryptChannelConfig } = await import('../src/services/notify.js');
  const [ch] = await env.db
    .insert(env.schema.channels)
    .values({
      name: 'test',
      type: 'dingtalk',
      configEnc: encryptChannelConfig({ webhook: 'http://127.0.0.1:9/robot' }),
      events: ['account.error'],
    })
    .returning();
  channelId = ch!.id;
});

after(async () => {
  await env?.close();
});

beforeEach(async () => {
  await env.db.delete(env.schema.jobs).where(eq(env.schema.jobs.type, 'notify'));
});

/** emitEvent 是异步发出的，等它把任务写进队列 */
async function alerts() {
  await new Promise((r) => setTimeout(r, 100));
  const rows = await env.db
    .select({ n: sql<number>`count(*)::int` })
    .from(env.schema.jobs)
    .where(and(eq(env.schema.jobs.type, 'notify'), sql`${env.schema.jobs.payload}->'notice'->>'event' = 'account.error'`, sql`(${env.schema.jobs.payload}->>'channelId')::int = ${channelId}`));
  return rows[0]!.n;
}

describe('账户异常通知', () => {
  test('持续失败时重试经过 connecting / syncing，也只通知一次', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    for (let i = 0; i < 4; i++) {
      await r.set('connecting');
      await r.set('error', 'IMAP 登录失败');
      await r.set('syncing');
      await r.set('error', 'Graph 返回 500');
    }
    assert.equal(await alerts(), 1);
  });

  test('失败和恢复来回切换时，冷却期内不重复通知', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    for (let i = 0; i < 3; i++) {
      await r.set('syncing');
      await r.set('error', '全量同步失败');
      await r.set('idle');
    }
    assert.equal(await alerts(), 1);
  });

  test('恢复后过了冷却期再失败，会再次通知', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    await r.set('error', '第一次');
    await r.set('idle');
    r.lastAlertAt -= status.ERROR_ALERT_COOLDOWN_MS;
    await r.set('error', '第二次');
    assert.equal(await alerts(), 2);
  });

  test('冷却期过了但一直没恢复，不再通知', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    await r.set('error', '第一次');
    r.lastAlertAt -= status.ERROR_ALERT_COOLDOWN_MS;
    await r.set('connecting');
    await r.set('error', '还是失败');
    assert.equal(await alerts(), 1);
  });

  test('瞬时网络超时/断连在阈值内自愈时不发通知', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    await r.set('connecting');
    await r.set('error', '连接超时：服务器无法访问（网络、防火墙或地区限制）');
    await r.set('connecting');
    await r.set('error', 'Connection not available');
    await r.set('idle');
    assert.equal(await alerts(), 0);

    // 恢复后再次出现单次瞬断也不发通知
    await r.set('error', 'Connection timed out: the server is unreachable');
    await r.set('idle');
    assert.equal(await alerts(), 0);
  });

  test('瞬时网络超时连续达到阈值后发一次通知，持续失败不重复发', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    for (let i = 0; i < status.TRANSIENT_ERROR_ALERT_THRESHOLD - 1; i++) {
      await r.set('connecting');
      await r.set('error', '连接超时：服务器无法访问（网络、防火墙或地区限制）');
    }
    assert.equal(await alerts(), 0);

    await r.set('connecting');
    await r.set('error', '连接超时：服务器无法访问（网络、防火墙或地区限制）');
    assert.equal(await alerts(), 1);

    await r.set('connecting');
    await r.set('error', '连接超时：服务器无法访问（网络、防火墙或地区限制）');
    assert.equal(await alerts(), 1);
  });

  test('瞬时失败后紧接着出现认证类错误，立即通知', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    await r.set('error', '连接超时：服务器无法访问（网络、防火墙或地区限制）');
    assert.equal(await alerts(), 0);
    await r.set('error', '认证失败：请检查用户名，并确认使用的是授权码 / 应用专用密码，而不是网页登录密码');
    assert.equal(await alerts(), 1);
  });

  test('上游 502/503/504 网关瞬断在阈值内自愈时不发通知，连续 3 次后告警', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    await r.set('error', '微软 Graph 接口出错：Graph 请求失败（502）');
    await r.set('idle');
    await r.set('error', 'Proton 接口请求失败（HTTP 503）');
    await r.set('idle');
    assert.equal(await alerts(), 0);

    await r.set('error', '微软 Graph 接口出错：Graph 请求失败（502）');
    await r.set('error', 'mail.com 接口请求失败（HTTP 504）');
    assert.equal(await alerts(), 0);
    await r.set('error', 'Outlook REST 接口出错：Outlook REST 请求失败（502）');
    assert.equal(await alerts(), 1);
  });

  test('微软 Exchange 后台切换瞬断在阈值内自愈时不发通知', async () => {
    const r = new status.StatusReporter(env.accounts.work.id);
    await r.set(
      'error',
      "Outlook REST 接口出错：Target resource '00034002' hosted on database '4c1154ff' is currently on backend 'Unknown'",
    );
    await r.set('idle');
    assert.equal(await alerts(), 0);
  });
});
