import { and, eq, inArray, isNull, notInArray, or } from 'drizzle-orm';
import { pollIntervalMsOf } from '../config.js';
import { db } from '../db/index.js';
import { accounts, folders, messages, type Account, type Folder } from '../db/schema.js';
import { isMessageDataError } from '../lib/db-errors.js';
import { bus, newMessagesEvent } from '../lib/events.js';
import { ingestMessage } from '../services/ingest.js';
import { isRecentMessage, onNewMessage } from '../services/pipeline.js';
import {
  buildMailcomMimeSource,
  describeMailcomError,
  mailcomDownloadAttachments,
  mailcomGetBody,
  mailcomGetHeaders,
  mailcomListFolders,
  mailcomListMessages,
  type MailcomMessageItem,
} from './mailcom.js';
import { arrivalPolicy, isDefaultSynced, nextUid, StatusReporter, type SyncPhase } from './status.js';

// 收件箱每 30 秒检查一次，垃圾箱隔一轮检查（每 60 秒），兼顾验证码速度和 API 频率
const INBOX_POLL_MS = 30_000;
const HOT_FOLDERS = ['\\Inbox', '\\Junk'];

type SyncKind = 'none' | 'inbox' | 'all';
const rank: Record<SyncKind, number> = { none: 0, inbox: 1, all: 2 };

function mailcomFlags(item: MailcomMessageItem, answered = false): string[] {
  const flags: string[] = [];
  if (item.seen) flags.push('\\Seen');
  if (item.flagged) flags.push('\\Flagged');
  if (answered) flags.push('\\Answered');
  return flags;
}

/**
 * mail.com 移动端 API 同步 worker：
 * - 文件夹通过 /folders 列出，识别收件箱、垃圾箱等
 * - 邮件通过 /Folder/{id}/Mail 按时间倒序拉取，新邮件取正文组装 MIME 走统一入库流程
 * - 收件箱和垃圾邮件每分钟轮询一次，其他文件夹按 pollInterval
 */
export class MailcomWorker {
  private abort = new AbortController();
  private pending: SyncKind = 'none';
  private draining: Promise<void> | null = null;
  private timers: NodeJS.Timeout[] = [];
  private running = false;
  private hotPollCount = 0;
  private syncDays = 90;
  private lastError = '';
  private status: StatusReporter;

  constructor(readonly accountId: number) {
    this.status = new StatusReporter(accountId);
  }

  start() {
    void this.begin();
  }

  async stop() {
    this.abort.abort();
    this.running = false;
    this.clearTimers();
    await this.draining;
  }

  private clearTimers() {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
  }

  requestSync(kind: Exclude<SyncKind, 'none'>) {
    if (rank[kind] > rank[this.pending]) this.pending = kind;
    if (!this.draining && this.running) this.draining = this.drain().finally(() => (this.draining = null));
  }

  private async begin() {
    const account = await db.query.accounts.findFirst({ where: eq(accounts.id, this.accountId) });
    if (!account || !account.enabled) {
      if (account) await this.status.set('disabled');
      return;
    }
    if (this.abort.signal.aborted) return;
    await this.status.set('connecting');
    if (this.abort.signal.aborted) return;
    this.running = true;
    this.timers.push(setInterval(() => this.requestSync('inbox'), INBOX_POLL_MS));
    this.timers.push(setInterval(() => this.requestSync('all'), pollIntervalMsOf(account)));
    this.requestSync('all');
  }

  private async drain() {
    while (this.pending !== 'none' && this.running) {
      const kind = this.pending;
      this.pending = 'none';
      try {
        const account = await db.query.accounts.findFirst({ where: eq(accounts.id, this.accountId) });
        if (!account) return;
        this.syncDays = account.syncSinceDays;
        if (kind === 'all' || this.status.last !== 'idle') await this.status.set('syncing');
        if (kind === 'all') await this.syncAll(account);
        else await this.syncInbox(account);
        if (this.abort.signal.aborted) return;
        if (kind === 'all' || this.status.last !== 'idle') await this.status.set('idle');
        this.lastError = '';
      } catch (err) {
        const message = describeMailcomError(err);
        if (message !== this.lastError) console.warn(`[sync:${this.accountId}] mail.com 同步失败: ${message}`);
        this.lastError = message;
        if (!this.abort.signal.aborted) await this.status.set('error', message);
        return;
      }
    }
  }

  private async syncAll(account: Account) {
    const list = await this.refreshFolders(account);
    for (const folder of list.filter((f) => f.syncEnabled)) {
      if (this.abort.signal.aborted) return;
      await this.syncFolder(account, folder);
    }
  }

  private async syncInbox(account: Account) {
    // 收件箱每 30 秒同步一次；垃圾箱隔一轮同步（每 60 秒），减少 mail.com API 频率
    this.hotPollCount++;
    const targets = this.hotPollCount % 2 === 0 ? HOT_FOLDERS : ['\\Inbox'];
    const list = await db.query.folders.findMany({
      where: and(eq(folders.accountId, this.accountId), inArray(folders.specialUse, targets)),
    });
    for (const f of list.sort((a, b) => HOT_FOLDERS.indexOf(a.specialUse!) - HOT_FOLDERS.indexOf(b.specialUse!))) {
      if (this.abort.signal.aborted) return;
      if (f.syncEnabled && f.remoteId) await this.syncFolder(account, f);
    }
  }

  private async refreshFolders(account: Account): Promise<Folder[]> {
    const listed = await mailcomListFolders(account);
    for (const f of listed) {
      const fields = {
        path: f.path,
        name: f.name,
        delimiter: '/',
        specialUse: f.specialUse,
        remoteId: f.remoteId,
        totalCount: f.totalCount,
      };
      const byId = await db
        .update(folders)
        .set(fields)
        .where(and(eq(folders.accountId, this.accountId), eq(folders.remoteId, f.remoteId)))
        .returning({ id: folders.id });
      if (byId.length) continue;
      await db
        .insert(folders)
        .values({
          accountId: this.accountId,
          ...fields,
          syncEnabled: isDefaultSynced('mailcom_mobile', f.path, f.specialUse),
        })
        .onConflictDoUpdate({ target: [folders.accountId, folders.path], set: { ...fields, deltaLink: null } });
    }
    const ids = listed.map((f) => f.remoteId);
    await db
      .delete(folders)
      .where(and(eq(folders.accountId, this.accountId), or(isNull(folders.remoteId), ids.length ? notInArray(folders.remoteId, ids) : undefined)));
    return db.query.folders.findMany({ where: eq(folders.accountId, this.accountId) });
  }

  private async syncFolder(account: Account, folder: Folder) {
    if (!folder.remoteId) return;
    const phase: SyncPhase = folder.deltaLink ? 'incremental' : 'initial';
    const amount = phase === 'initial' ? 100 : 50;
    const cutoff = this.syncDays > 0 ? Date.now() - this.syncDays * 86_400_000 : 0;
    const started = Date.now();

    const list = await mailcomListMessages(account, folder.remoteId, amount);
    const { notify, automate } = arrivalPolicy('mailcom_mobile', folder, phase);

    let added = 0;
    let changed = 0;
    const incoming = [];

    for (const item of list) {
      if (this.abort.signal.aborted) return;
      if (cutoff && item.receivedAt && item.receivedAt.getTime() < cutoff) continue;

      const existing = await db.query.messages.findFirst({
        where: and(eq(messages.accountId, this.accountId), eq(messages.remoteId, item.remoteId)),
        columns: { id: true, folderId: true, answered: true, seen: true, flagged: true },
      });
      if (existing) {
        const moved = existing.folderId !== folder.id;
        const flagChanged =
          existing.seen !== item.seen ||
          existing.flagged !== item.flagged ||
          existing.answered !== item.answered;
        if (!moved && !flagChanged) continue;
        await db
          .update(messages)
          .set({
            ...(moved ? { folderId: folder.id, uid: await nextUid(folder.id) } : {}),
            ...(flagChanged
              ? {
                  seen: item.seen,
                  flagged: item.flagged,
                  answered: item.answered,
                  flags: mailcomFlags(item, item.answered),
                }
              : {}),
          })
          .where(eq(messages.id, existing.id));
        changed++;
        continue;
      }

      const [{ body, isHtml }, extraHeaders] = await Promise.all([
        mailcomGetBody(account, item.remoteId),
        mailcomGetHeaders(account, item.remoteId),
      ]);
      const attachments = item.hasAttachments
        ? await mailcomDownloadAttachments(account, item.remoteId, item.attachments)
        : undefined;
      const source = buildMailcomMimeSource(account.email, item, body, isHtml, attachments, extraHeaders);

      let row: Awaited<ReturnType<typeof ingestMessage>>;
      try {
        row = await ingestMessage({
          accountId: this.accountId,
          folderId: folder.id,
          uid: await nextUid(folder.id),
          remoteId: item.remoteId,
          source,
          flags: mailcomFlags(item, item.answered),
          internalDate: item.receivedAt ?? undefined,
          size: source.length,
        });
      } catch (err) {
        if (!isMessageDataError(err)) throw err;
        console.warn(`[mailcom:${this.accountId}] ${folder.path} ${item.remoteId} 邮件数据无法入库，已跳过：`, (err as Error).message);
        continue;
      }
      added++;
      if (notify && row.inserted && !row.seen && isRecentMessage(row.date)) incoming.push(row);
      if (automate && row.inserted) await onNewMessage(row.id, row.date);
    }

    if (added) {
      bus.publish(newMessagesEvent('mailcom_mobile', folder, added, incoming));
      console.log(`[sync:${this.accountId}] ${folder.path}: 新增 ${added} 封，用时 ${((Date.now() - started) / 1000).toFixed(1)}s`);
    }

    const unread = await db.$count(messages, and(eq(messages.folderId, folder.id), eq(messages.seen, false)));
    await db
      .update(folders)
      .set({ deltaLink: 'synced', unreadCount: unread, lastSyncAt: new Date() })
      .where(eq(folders.id, folder.id));
    if (changed) bus.publish({ type: 'messages.updated', accountId: this.accountId, folderId: folder.id });
  }
}
