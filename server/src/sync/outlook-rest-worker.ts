import { and, eq, inArray, isNull, notInArray, or } from 'drizzle-orm';
import { pollIntervalMsOf } from '../config.js';
import { db } from '../db/index.js';
import { accounts, folders, messages, type Account, type Folder } from '../db/schema.js';
import { isMessageDataError } from '../lib/db-errors.js';
import { bus, newMessagesEvent } from '../lib/events.js';
import { ingestMessage } from '../services/ingest.js';
import { isReauthRequired } from '../services/oauth.js';
import { isRecentMessage, onNewMessage } from '../services/pipeline.js';
import {
  buildOutlookRestMimeSource,
  describeOutlookRestError,
  outlookRestGetHeaders,
  outlookRestJson,
  outlookRestListAttachments,
  type OutlookRestFolder,
  type OutlookRestMessage,
} from './outlook-rest.js';
import { arrivalPolicy, isDefaultSynced, nextUid, StatusReporter, type SyncPhase } from './status.js';

const INBOX_POLL_MS = 30_000;
const HOT_FOLDERS = ['\\Inbox', '\\Junk'];

const WELL_KNOWN: Record<string, string> = {
  inbox: '\\Inbox',
  sentitems: '\\Sent',
  drafts: '\\Drafts',
  junkemail: '\\Junk',
  deleteditems: '\\Trash',
  archive: '\\Archive',
};

type SyncKind = 'none' | 'inbox' | 'all';
const rank: Record<SyncKind, number> = { none: 0, inbox: 1, all: 2 };

function restFlags(item: OutlookRestMessage, answered = false): string[] {
  const flags: string[] = [];
  if (item.IsRead) flags.push('\\Seen');
  if (item.Flag?.FlagStatus === 'Flagged') flags.push('\\Flagged');
  if (answered) flags.push('\\Answered');
  return flags;
}

/**
 * Outlook REST API v2.0（outlook.office.com/api/v2.0）同步 worker：
 * 适用于授权范围为 https://outlook.office.com/Mail.ReadWrite 的微软令牌（如 Thunderbird 公共客户端令牌），
 * 即使账号未启用 IMAP 也能直接收发信。
 */
export class OutlookRestWorker {
  private abort = new AbortController();
  private pending: SyncKind = 'none';
  private draining: Promise<void> | null = null;
  private timers: NodeJS.Timeout[] = [];
  private running = false;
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
        const message = describeOutlookRestError(err);
        if (message !== this.lastError) console.warn(`[sync:${this.accountId}] Outlook REST 同步失败: ${message}`);
        this.lastError = message;
        if (!this.abort.signal.aborted) await this.status.set('error', message);
        if (isReauthRequired(err)) {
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
    const specialById = new Map<string, string>();
    await Promise.all(
      Object.entries(WELL_KNOWN).map(async ([name, special]) => {
        try {
          const f = await outlookRestJson<OutlookRestFolder>(account, `/me/mailFolders/${name}?$select=Id`);
          if (f?.Id) specialById.set(f.Id, special);
        } catch {
          // ignore missing well-known folder
        }
      }),
    );

    const listed: Array<OutlookRestFolder & { path: string }> = [];
    const walk = async (url: string, prefix: string) => {
      for (let next: string | undefined = url; next; ) {
        const page: { value?: OutlookRestFolder[]; '@odata.nextLink'?: string } = await outlookRestJson(account, next);
        for (const f of page.value ?? []) {
          const path = prefix ? `${prefix}/${f.DisplayName}` : f.DisplayName;
          listed.push({ ...f, path });
          if (f.ChildFolderCount) {
            await walk(`/me/mailFolders/${encodeURIComponent(f.Id)}/childFolders?$top=100`, path);
          }
        }
        next = page['@odata.nextLink'];
      }
    };
    await walk('/me/mailFolders?$top=100', '');

    for (const f of listed) {
      const specialUse = specialById.get(f.Id) ?? null;
      const fields = {
        path: f.path,
        name: f.DisplayName,
        delimiter: '/',
        specialUse,
        remoteId: f.Id,
        totalCount: Number(f.TotalItemCount ?? 0),
      };
      const byId = await db
        .update(folders)
        .set(fields)
        .where(and(eq(folders.accountId, this.accountId), eq(folders.remoteId, f.Id)))
        .returning({ id: folders.id });
      if (byId.length) continue;
      await db
        .insert(folders)
        .values({
          accountId: this.accountId,
          ...fields,
          syncEnabled: isDefaultSynced('outlook_rest', f.path, specialUse),
        })
        .onConflictDoUpdate({ target: [folders.accountId, folders.path], set: { ...fields, deltaLink: null } });
    }
    const ids = listed.map((f) => f.Id);
    await db
      .delete(folders)
      .where(and(eq(folders.accountId, this.accountId), or(isNull(folders.remoteId), ids.length ? notInArray(folders.remoteId, ids) : undefined)));
    return db.query.folders.findMany({ where: eq(folders.accountId, this.accountId) });
  }

  private async syncFolder(account: Account, folder: Folder) {
    if (!folder.remoteId) return;
    const phase: SyncPhase = folder.deltaLink ? 'incremental' : 'initial';
    const top = phase === 'initial' ? 100 : 50;
    const cutoff = this.syncDays > 0 ? Date.now() - this.syncDays * 86_400_000 : 0;
    const started = Date.now();

    const page = await outlookRestJson<{ value?: OutlookRestMessage[] }>(
      account,
      `/me/mailFolders/${encodeURIComponent(folder.remoteId)}/messages?$top=${top}&$orderby=ReceivedDateTime%20desc`,
    );
    const items = page.value ?? [];
    const { notify, automate } = arrivalPolicy('outlook_rest', folder, phase);

    let added = 0;
    let changed = 0;
    const incoming = [];

    for (const item of items) {
      if (this.abort.signal.aborted) return;
      const ts = item.ReceivedDateTime ? Date.parse(item.ReceivedDateTime) : 0;
      if (cutoff && ts && ts < cutoff) continue;

      const existing = await db.query.messages.findFirst({
        where: and(eq(messages.accountId, this.accountId), eq(messages.remoteId, item.Id)),
        columns: { id: true, folderId: true, answered: true, seen: true, flagged: true },
      });
      if (existing) {
        const flags = restFlags(item, existing.answered);
        const seen = flags.includes('\\Seen');
        const flagged = flags.includes('\\Flagged');
        const moved = existing.folderId !== folder.id;
        if (!moved && existing.seen === seen && existing.flagged === flagged) continue;
        await db
          .update(messages)
          .set({ flags, seen, flagged, ...(moved ? { folderId: folder.id, uid: await nextUid(folder.id) } : {}) })
          .where(eq(messages.id, existing.id));
        changed++;
        continue;
      }

      const [extraHeaders, attachments] = await Promise.all([
        outlookRestGetHeaders(account, item.Id),
        item.HasAttachments ? outlookRestListAttachments(account, item.Id) : Promise.resolve(undefined),
      ]);
      const source = buildOutlookRestMimeSource(account.email, item, attachments, extraHeaders);
      let row: Awaited<ReturnType<typeof ingestMessage>>;
      try {
        row = await ingestMessage({
          accountId: this.accountId,
          folderId: folder.id,
          uid: await nextUid(folder.id),
          remoteId: item.Id,
          source,
          flags: restFlags(item),
          internalDate: item.ReceivedDateTime,
          size: source.length,
        });
      } catch (err) {
        if (!isMessageDataError(err)) throw err;
        console.warn(`[outlook-rest:${this.accountId}] ${folder.path} ${item.Id} 邮件数据无法入库，已跳过：`, (err as Error).message);
        continue;
      }
      added++;
      if (notify && row.inserted && !row.seen && isRecentMessage(row.date)) incoming.push(row);
      if (automate && row.inserted) await onNewMessage(row.id, row.date);
    }

    if (added) {
      bus.publish(newMessagesEvent('outlook_rest', folder, added, incoming));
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
