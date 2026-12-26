/**
 * IMAP 收件箱轻量轮询策略：
 * - Gmail 等支持标准 IDLE 推送的服务器保持原生 IDLE，避免无谓的 STATUS 请求；
 * - 不声明 IDLE 的服务器（如 163）或声明 IDLE 但不主动推送 EXISTS 的国内邮箱（如 QQ / Foxmail），
 *   每 30 秒用轻量 STATUS INBOX (UIDNEXT) 检查一次，UIDNEXT 变化才触发增量同步。
 */
export const INBOX_POLL_MS = 30_000;

export const NO_RELIABLE_IDLE_HOSTS = new Set([
  'imap.qq.com',
  'imap.exmail.qq.com',
  'imap.163.com',
  'imap.126.com',
  'imap.yeah.net',
]);

export function needsInboxStatusPoll(imapHost: string, capabilities: { has(cap: string): boolean }): boolean {
  return !capabilities.has('IDLE') || NO_RELIABLE_IDLE_HOSTS.has(imapHost.trim().toLowerCase());
}
