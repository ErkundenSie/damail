import { and, eq, inArray, isNull, notInArray, or } from 'drizzle-orm';
import { pollIntervalMsOf } from '../config.js';
import { db } from '../db/index.js';
import { accounts, folders, messages, type Account, type Folder } from '../db/schema.js';
import { isMessageDataError } from '../lib/db-errors.js';
import { bus, newMessagesEvent } from '../lib/events.js';
import { ingestMessage } from '../services/ingest.js';
import { isRecentMessage, onNewMessage } from '../services/pipeline.js';
import {
  decryptProtonMessageToMime,
  describeProtonError,
  getAccountProtonKeys,
  ProtonError,
  protonDownloadAttachments,
  protonGetMessage,
  protonListFolders,
  protonListMessages,
  type ProtonMessageSummary,
} from './proton.js';
import { arrivalPolicy, isDefaultSynced, nextUid, StatusReporter, type SyncPhase } from './status.js';

const INBOX_POLL_MS = 60_000;
const HOT_FOLDERS = ['\\Inbox', '\\Junk'];

type SyncKind = 'none' | 'inbox' | 'all';
const rank: Record<SyncKind, number> = { none: 0, inbox: 1, all: 2 };

function protonFlags(item: ProtonMessageSummary): string[] {
  const flags: string[] = [];
  if (item.Unread === 0) flags.push('\\Seen');
  if (item.Starred === 1 || item.LabelIDs?.includes('10')) flags.push('\\Flagged');
  if (item.IsReplied === 1 || item.IsRepliedAll === 1) flags.push('\\Answered');
  return flags;
}

/**
 * Proton Mail 原生 API 同步 worker：
 * - 通过 /mail/v4/messages/count + /core/v4/labels 列出系统与自定义文件夹
 * - 拉取新邮件并本地用 OpenPGP 私钥解密，组装标准 RFC822 MIME 走统一入库流程
 * - 收件箱和垃圾邮件每分钟轮询一次，其他文件夹按 pollInterval
 */
export class ProtonWorker {
  private abort = new AbortController();
  private pending: SyncKind = 'none';
  private draining: Promise<void> | null = null;
  private timers: NodeJS.Timeout[] = [];
  private running = false;
  private syncDays = 0;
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
        const message = describeProtonError(err);
        if (message !== this.lastError) console.warn(`[sync:${this.accountId}] Proton 同步失败: ${message}`);
        this.lastError = message;
        if (!this.abort.signal.aborted) await this.status.set('error', message);
        if (err instanceof ProtonError && err.authFailed) {
          // 会话失效后停止高频重试，避免触发 Proton 风控
          this.running = false;
          this.pending = 'none';
          this.clearTimers();
        }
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
    const list = await db.query.folders.findMany({
      where: and(eq(folders.accountId, this.accountId), inArray(folders.specialUse, HOT_FOLDERS)),
    });
    for (const f of list.sort((a, b) => HOT_FOLDERS.indexOf(a.specialUse!) - HOT_FOLDERS.indexOf(b.specialUse!))) {
      if (this.abort.signal.aborted) return;
      if (f.syncEnabled && f.remoteId) await this.syncFolder(account, f);
    }
  }

  private async refreshFolders(account: Account): Promise<Folder[]> {
    const listed = await protonListFolders(account);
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
          syncEnabled: isDefaultSynced('proton', f.path, f.specialUse),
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
    const pageSize = phase === 'initial' ? 100 : 50;
    const cutoffSec = this.syncDays > 0 ? Math.floor((Date.now() - this.syncDays * 86_400_000) / 1000) : 0;
    const started = Date.now();

    const list = await protonListMessages(account, folder.remoteId, pageSize);
    const { notify, automate } = arrivalPolicy('proton', folder, phase);

    let keys: Awaited<ReturnType<typeof getAccountProtonKeys>> | null = null;
    let added = 0;
    let changed = 0;
    const incoming = [];

    for (const item of list) {
      if (this.abort.signal.aborted) return;
      if (cutoffSec && item.Time && item.Time < cutoffSec) continue;

      const existing = await db.query.messages.findFirst({
        where: and(eq(messages.accountId, this.accountId), eq(messages.remoteId, item.ID)),
        columns: { id: true, folderId: true, answered: true, seen: true, flagged: true },
      });
      if (existing) {
        const flags = protonFlags(item);
        const seen = flags.includes('\\Seen');
        const flagged = flags.includes('\\Flagged');
        const answered = flags.includes('\\Answered');
        const moved = existing.folderId !== folder.id;
        if (!moved && existing.seen === seen && existing.flagged === flagged && existing.answered === answered) continue;
        await db
          .update(messages)
          .set({ flags, seen, flagged, answered, ...(moved ? { folderId: folder.id, uid: await nextUid(folder.id) } : {}) })
          .where(eq(messages.id, existing.id));
        changed++;
        continue;
      }

      if (!keys) keys = await getAccountProtonKeys(account);
      const detail = await protonGetMessage(account, item.ID);
      const attachments =
        detail.MIMEType !== 'multipart/mixed' && detail.Attachments?.length
          ? await protonDownloadAttachments(account, detail, keys)
          : undefined;
      const source = await decryptProtonMessageToMime(account.email, detail, keys, attachments);

      let row: Awaited<ReturnType<typeof ingestMessage>>;
      try {
        row = await ingestMessage({
          accountId: this.accountId,
          folderId: folder.id,
          uid: await nextUid(folder.id),
          remoteId: item.ID,
          source,
          flags: protonFlags(detail),
          internalDate: detail.Time ? new Date(detail.Time * 1000) : undefined,
          size: source.length,
        });
      } catch (err) {
        if (!isMessageDataError(err)) throw err;
        console.warn(`[proton:${this.accountId}] ${folder.path} ${item.ID} 邮件数据无法入库，已跳过：`, (err as Error).message);
        continue;
      }
      added++;
      if (notify && row.inserted && !row.seen && isRecentMessage(row.date)) incoming.push(row);
      if (automate && row.inserted) await onNewMessage(row.id, row.date);
    }

    if (added) {
      bus.publish(newMessagesEvent('proton', folder, added, incoming));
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
