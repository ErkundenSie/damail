import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { INBOX_POLL_MS, needsInboxStatusPoll } from '../src/sync/imap-policy.js';

describe('IMAP 收件箱轻量轮询策略', () => {
  const withIdle = new Set(['IMAP4rev1', 'IDLE']);
  const withoutIdle = new Set(['IMAP4rev1', 'NAMESPACE']);

  test('轻量轮询间隔为 30 秒', () => {
    assert.equal(INBOX_POLL_MS, 30_000);
  });

  test('Gmail 声明 IDLE 时保持原生 IDLE 推送，不开启 30s STATUS 轮询', () => {
    assert.equal(needsInboxStatusPoll('imap.gmail.com', withIdle), false);
    assert.equal(needsInboxStatusPoll('imap.fastmail.com', withIdle), false);
  });

  test('不支持 IDLE 的 IMAP 服务器（如 163 或自定义）开启 30s STATUS 轮询', () => {
    assert.equal(needsInboxStatusPoll('imap.163.com', withoutIdle), true);
    assert.equal(needsInboxStatusPoll('mail.example.com', withoutIdle), true);
  });

  test('已知 IDLE 推送不可靠的国内邮箱即使声明 IDLE 也开启 30s STATUS 轮询', () => {
    assert.equal(needsInboxStatusPoll('imap.qq.com', withIdle), true);
    assert.equal(needsInboxStatusPoll(' IMAP.QQ.COM ', withIdle), true);
    assert.equal(needsInboxStatusPoll('imap.exmail.qq.com', withIdle), true);
    assert.equal(needsInboxStatusPoll('imap.163.com', withIdle), true);
    assert.equal(needsInboxStatusPoll('imap.126.com', withIdle), true);
    assert.equal(needsInboxStatusPoll('imap.yeah.net', withIdle), true);
  });
});
