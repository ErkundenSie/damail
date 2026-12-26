import { ApiOutlined, CheckCircleFilled, CopyOutlined, DeleteOutlined, InfoCircleOutlined, KeyOutlined, LinkOutlined, MailOutlined, PlusOutlined, RightOutlined } from '@ant-design/icons';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Alert, App, Button, Checkbox, Flex, Form, Input, InputNumber, Modal, Select, Space, Switch, Typography } from 'antd';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useNavigate } from 'react-router';
import { ProxyField } from '../../components/ProxyField';
import { SenderAvatar } from '../../components/SenderAvatar';
import { providerIconDomain } from '../../lib/format';
import { tip } from '../../lib/form';
import { findExtraImapPreset, parseQuickAccount } from '../../lib/quickAccountParse';
import { ApiError, api, type Account, type OAuthProvider, type Provider, type SendAlias } from '../../api';
import { OAUTH_META, OAUTH_PROVIDERS, oauthProviderOf, startOAuth, useOAuthConfig } from './OAuth';
import { useIsMobile } from '../../hooks/viewport';
import { t } from '../../i18n';

type Values = {
  name: string;
  email: string;
  displayName?: string;
  aliases?: SendAlias[];
  provider: string;
  protocol?: 'imap' | 'graph' | 'outlook_rest' | 'mailcom_mobile' | 'proton';
  username: string;
  secret?: string;
  oauthClientId?: string;
  oauthRefreshToken?: string;
  imapHost: string;
  imapPort: number;
  imapSecure: boolean;
  smtpHost?: string;
  smtpPort?: number;
  smtpSecure?: boolean;
  syncSinceDays: number;
  // 0 表示用默认间隔，保存时转成 null
  pollIntervalSec: number;
  proxyId: number | null;
};

// 同步间隔可选值（秒）；最短 1 分钟，太频繁容易被邮件服务商限流
const POLL_OPTIONS = [60, 120, 300, 600, 900, 1800, 3600];
/** 同步间隔的文字：整小时显示小时，其余显示分钟 */
export const minutes = (sec: number) => (sec % 3600 === 0 ? t.accountForm.hours(sec / 3600) : t.accountForm.minutes(Math.round(sec / 60)));

type Mode = 'direct' | 'oauth';

// 放在「高级设置」里的字段：校验没通过时自动展开，免得错误提示藏在折叠里
const ADVANCED_FIELDS = ['username', 'imapHost', 'imapPort', 'smtpHost', 'smtpPort', 'syncSinceDays', 'pollIntervalSec'];
const hitsAdvanced = (err: unknown) =>
  !!(err as { errorFields?: Array<{ name: (string | number)[] }> })?.errorFields?.some((f) => ADVANCED_FIELDS.includes(String(f.name[0])));

type SmtpResult = { ok: true } | { ok: false; error: string };
type ProtonHv = { token: string; method: string; webUrl: string; title?: string };
type TestResult =
  | { ok: true; graph?: boolean; mailcom?: boolean; proton?: boolean; protonSessionId?: string; folders: { path: string }[]; idle: boolean; condstore: boolean; smtp?: SmtpResult }
  | { ok: false; error: string; humanVerification?: ProtonHv; totpRequired?: boolean };

function MethodCard({ active, icon, title, desc, onClick }: { active: boolean; icon: ReactNode; title: string; desc: string; onClick: () => void }) {
  return (
    <button type="button" role="radio" aria-checked={active} className={`choice-card${active ? ' is-active' : ''}`} onClick={onClick}>
      <span className="choice-card-icon">{icon}</span>
      <span style={{ minWidth: 0 }}>
        <Typography.Text strong style={{ display: 'block' }}>
          {title}
        </Typography.Text>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {desc}
        </Typography.Text>
      </span>
    </button>
  );
}

function SectionTitle({ children }: { children: ReactNode }) {
  return (
    <Typography.Text strong className="form-section-title" style={{ display: 'block' }}>
      {children}
    </Typography.Text>
  );
}

function OAuthProviderRow({ provider, onConfigure }: { provider: OAuthProvider; onConfigure: () => void }) {
  const meta = OAUTH_META[provider];
  const cfg = useOAuthConfig(provider);
  const ready = Boolean(cfg.data?.clientId && cfg.data.hasSecret);
  return (
    <div className="oauth-provider">
      <Flex align="center" gap={12} className="oauth-provider-head">
        <span className="channel-type-icon" style={{ width: 40, height: 40, fontSize: 20, background: meta.brand }}>
          {meta.icon}
        </span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <Typography.Text strong style={{ display: 'block' }}>
            {meta.account}
          </Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {meta.desc}
          </Typography.Text>
        </div>
        <Button type="primary" icon={<LinkOutlined />} disabled={!ready} loading={cfg.isPending} onClick={() => startOAuth(provider)}>
          {t.accountForm.loginAuthorize}
        </Button>
      </Flex>
      {!cfg.isPending && (
        <Flex align="center" gap={8} className="oauth-provider-status">
          {ready ? (
            <>
              <CheckCircleFilled style={{ color: 'var(--ant-color-success)' }} />
              <Typography.Text type="secondary">{t.accountForm.appConfigured(meta.consoleName)}</Typography.Text>
              <Typography.Link onClick={onConfigure}>{t.accountForm.editConfig}</Typography.Link>
            </>
          ) : (
            <>
              <Typography.Text type="warning">{t.accountForm.needApp(meta.consoleName)}</Typography.Text>
              <Typography.Link onClick={onConfigure}>{t.accountForm.configure}</Typography.Link>
            </>
          )}
        </Flex>
      )}
    </div>
  );
}

/** OAuth2 授权：Microsoft（Outlook / Microsoft 365）和 Google（Gmail / Workspace） */
function OAuthPanel({ onConfigure }: { onConfigure: (provider: OAuthProvider) => void }) {
  return (
    <>
      <SectionTitle>{t.accountForm.pickAccountType}</SectionTitle>
      <Flex vertical gap={10}>
        {OAUTH_PROVIDERS.map((p) => (
          <OAuthProviderRow key={p} provider={p} onConfigure={() => onConfigure(p)} />
        ))}
      </Flex>
      <ol className="channel-steps" style={{ marginTop: 16, marginBottom: 0 }}>
        {t.accountForm.oauthSteps.map((s) => (
          <li key={s}>{s}</li>
        ))}
      </ol>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, margin: '12px 2px 0' }}>
        {t.accountForm.oauthOthers}
      </Typography.Paragraph>
    </>
  );
}

/** 服务器上配置的默认同步间隔（没给邮箱单独设置时用它） */
export const useSyncDefaults = () =>
  useQuery({
    queryKey: ['sync-defaults'],
    queryFn: () => api<{ pollIntervalSec: number }>('/api/admin/sync-defaults'),
    staleTime: Infinity,
  });

function HistoryRange({ value = 90, onChange }: { value?: number; onChange?: (days: number) => void }) {
  const previousDays = useRef(90);
  if (value > 0) previousDays.current = value;
  return (
    <Flex vertical gap={8}>
      <Checkbox checked={value === 0} onChange={(e) => onChange?.(e.target.checked ? 0 : previousDays.current)}>
        {t.accountForm.allHistory}
      </Checkbox>
      {value !== 0 && (
        <InputNumber
          value={value}
          min={1}
          max={36500}
          prefix={t.accountForm.recent}
          suffix={t.accountForm.daysOfMail}
          onChange={(days) => onChange?.(days ?? 90)}
          style={{ width: '100%' }}
        />
      )}
    </Flex>
  );
}

export function AccountForm({
  open,
  account,
  showHistory = false,
  onClose,
}: {
  open: boolean;
  account: Account | null;
  /** 打开时展开高级设置，并滚动到历史同步范围 */
  showHistory?: boolean;
  onClose: () => void;
}) {
  const { message } = App.useApp();
  const qc = useQueryClient();
  const isMobile = useIsMobile();
  const navigate = useNavigate();
  const [form] = Form.useForm<Values>();
  const [mode, setMode] = useState<Mode>('direct');
  const [advanced, setAdvanced] = useState(false);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<TestResult | null>(null);
  const [quickInput, setQuickInput] = useState('');
  const [quickError, setQuickError] = useState<string | null>(null);
  const [protonHv, setProtonHv] = useState<ProtonHv | null>(null);
  const [protonTotpRequired, setProtonTotpRequired] = useState(false);
  const [protonTotp, setProtonTotp] = useState('');
  const [protonSessionId, setProtonSessionId] = useState<string | undefined>(undefined);
  const [protonSessionToken, setProtonSessionToken] = useState('');
  const PROTON_FORK_CMD = "(async()=>{const v=(await fetch('/assets/version.json').then(r=>r.json())).version;const seg=(location.pathname.split('/u/')[1]||'').split('/')[0];const app=location.hostname.startsWith('mail.')?'web-mail@'+v:'web-account@'+v;const list=[];for(const st of [localStorage,sessionStorage]){try{for(const k of Object.keys(st).filter(x=>x.startsWith('ps-'))){try{const o=JSON.parse(st[k]);if(o&&o.UID)list.push({k,p:seg&&k==='ps-'+seg?0:1,t:o.persistedAt||0,u:o.UID});}catch{}}}catch{}}list.sort((a,b)=>a.p-b.p||b.t-a.t);if(!list.length){console.error('未找到已登录会话，请先登录 account.proton.me');return;}let last=null;for(const c of list){const r=await fetch('/api/auth/v4/sessions/forks',{method:'POST',credentials:'include',headers:{'content-type':'application/json','x-pm-uid':c.u,'x-pm-appversion':app},body:JSON.stringify({ChildClientID:'web-mail',Independent:0})}).then(r=>r.json());last=r;if(r.Selector){console.log('Proton Selector:',r.Selector);try{copy(r.Selector);}catch{}window.prompt('复制下面这段 Selector 粘贴回 DaMail：',r.Selector);return;}}console.error('获取 Selector 失败:',last);})();";
  const providers = useQuery({ queryKey: ['providers'], queryFn: () => api<Provider[]>('/api/admin/providers') });
  const defaultPoll = useSyncDefaults().data?.pollIntervalSec;
  const providerId = Form.useWatch('provider', form);
  const formProtocol = Form.useWatch('protocol', form);
  const oauthClientId = Form.useWatch('oauthClientId', form);
  const oauthRefreshToken = Form.useWatch('oauthRefreshToken', form);
  const email = Form.useWatch('email', form) ?? '';
  const provider = providers.data?.find((p) => p.id === providerId);
  // 直连能用的服务商；只能 OAuth 的（Outlook）放在 OAuth2 里
  const directProviders = providers.data?.filter((p) => !p.requiresOAuth) ?? [];
  const hasDirectGraph = Boolean(oauthClientId && oauthRefreshToken);
  const isOAuth = account?.authType === 'oauth2';
  const isGraph = account?.protocol === 'graph' || account?.protocol === 'outlook_rest' || formProtocol === 'graph' || formProtocol === 'outlook_rest' || hasDirectGraph;
  const isMailcom = account?.protocol === 'mailcom_mobile' || formProtocol === 'mailcom_mobile' || provider?.protocol === 'mailcom_mobile';
  const isProton = account?.protocol === 'proton' || formProtocol === 'proton' || provider?.protocol === 'proton';
  const hideServers = isGraph || isMailcom || isProton;
  const domain = email.split('@')[1]?.toLowerCase();
  const needsOAuth = !account && !hasDirectGraph && !!domain && !!providers.data?.some((p) => p.requiresOAuth && p.domains.includes(domain));
  // 用户名、显示名称是根据邮箱自动填的，邮箱改了就跟着改；用户自己改过的不动
  const autoFilled = useRef('');

  useEffect(() => {
    if (!open) return;
    setResult(null);
    setQuickInput('');
    setQuickError(null);
    setProtonHv(null);
    setProtonTotpRequired(false);
    setProtonTotp('');
    setProtonSessionId(undefined);
    setProtonSessionToken('');
    setMode('direct');
    setAdvanced(showHistory);
    autoFilled.current = '';
    form.resetFields();
    if (account)
      form.setFieldsValue({
        ...account,
        displayName: account.displayName ?? undefined,
        aliases: account.aliases ?? [],
        smtpHost: account.smtpHost ?? undefined,
        smtpPort: account.smtpPort ?? undefined,
        smtpSecure: account.smtpSecure ?? undefined,
        pollIntervalSec: account.pollIntervalSec ?? 0,
      });
  }, [open, account, showHistory, form]);

  const historyRef = useRef<HTMLDivElement>(null);

  const applyProvider = (id: string) => {
    const p = providers.data?.find((x) => x.id === id);
    if (!p) return;
    setResult(null);
    setProtonHv(null);
    setProtonTotpRequired(false);
    setProtonSessionId(undefined);
    setProtonSessionToken('');
    form.setFieldsValue({
      provider: p.id,
      protocol: p.protocol ?? 'imap',
      ...((p.protocol === 'mailcom_mobile' || p.protocol === 'proton') && !account ? { syncSinceDays: 0 } : {}),
      oauthClientId: undefined,
      oauthRefreshToken: undefined,
      imapHost: p.imap.host,
      imapPort: p.imap.port,
      imapSecure: p.imap.secure,
      smtpHost: p.smtp.host,
      smtpPort: p.smtp.port,
      smtpSecure: p.smtp.secure,
    });
  };

  // 解析单条快捷格式并填充表单
  const applyQuickFormat = (rawText?: string) => {
    const text = rawText ?? quickInput;
    const parsed = parseQuickAccount(text, providers.data ?? []);
    if (!parsed.ok) {
      if (parsed.reason === 'empty') {
        setQuickError(null);
        return;
      }
      const errMap = {
        format: t.accountForm.quickParseFormatError,
        email: t.accountForm.quickParseEmailError,
        password: t.accountForm.quickParsePasswordError,
      };
      setQuickError(errMap[parsed.reason]);
      return;
    }
    setQuickError(null);
    setResult(null);
    setProtonHv(null);
    setProtonTotpRequired(false);
    setProtonSessionId(undefined);
    const d = parsed.data;
    autoFilled.current = d.email;
    form.setFieldsValue({
      email: d.email,
      username: d.email,
      name: d.email,
      provider: d.providerId,
      protocol: d.protocol,
      ...(d.protocol === 'mailcom_mobile' || d.protocol === 'proton' ? { syncSinceDays: 0 } : {}),
      secret: d.password,
      oauthClientId: d.oauthClientId,
      oauthRefreshToken: d.oauthRefreshToken,
      imapHost: d.imapHost,
      imapPort: d.imapPort,
      imapSecure: d.imapSecure,
      smtpHost: d.smtpHost,
      smtpPort: d.smtpPort,
      smtpSecure: d.smtpSecure,
    });
    if (d.protocol === 'imap' && !d.imapHost) {
      setAdvanced(true);
      message.info(t.accountForm.quickParsedNeedServer);
    } else {
      message.success(t.accountForm.quickParsed(d.providerLabel));
    }
  };

  // 输入邮箱后自动识别服务商、填充用户名和显示名称
  const onEmailBlur = () => {
    const value: string = (form.getFieldValue('email') ?? '').trim();
    const d = value.split('@')[1]?.toLowerCase();
    if (!d) return;
    for (const field of ['username', 'name'] as const) {
      const cur = form.getFieldValue(field);
      if (!cur || cur === autoFilled.current) form.setFieldValue(field, value);
    }
    autoFilled.current = value;
    if (account || hasDirectGraph) return;
    const match = directProviders.find((p) => p.domains.includes(d));
    if (match) {
      applyProvider(match.id);
      return;
    }
    const extra = findExtraImapPreset(d);
    if (extra) {
      form.setFieldsValue({
        provider: 'custom',
        protocol: 'imap',
        imapHost: extra.imap.host,
        imapPort: extra.imap.port,
        imapSecure: extra.imap.secure,
        smtpHost: extra.smtp.host,
        smtpPort: extra.smtp.port,
        smtpSecure: extra.smtp.secure,
      });
    }
  };

  const test = async () => {
    let values: Partial<Values>;
    const fieldsToValidate: (keyof Values)[] = hasDirectGraph
      ? ['email']
      : isMailcom || isProton
        ? ['email', ...(account ? [] : ['secret' as const])]
        : ['email', 'imapHost', 'imapPort', 'username', ...(account ? [] : ['secret' as const])];
    try {
      values = await form.validateFields(fieldsToValidate);
    } catch (err) {
      if (hitsAdvanced(err)) setAdvanced(true);
      return;
    }
    setTesting(true);
    setResult(null);
    try {
      const all = form.getFieldsValue(true);
      const res = await api<TestResult>('/api/admin/accounts/test', {
        method: 'POST',
        body: {
          ...all,
          ...values,
          id: account?.id,
          ...(protonHv ? { protonHvToken: protonHv.token, protonHvMethod: protonHv.method } : {}),
          ...(protonTotp.trim() ? { protonTotp: protonTotp.trim() } : {}),
          ...(protonSessionToken.trim() ? { protonSessionToken: protonSessionToken.trim() } : {}),
        },
      });
      setResult(res);
      if (res.ok) {
        setProtonHv(null);
        setProtonTotpRequired(false);
        if (res.protonSessionId) setProtonSessionId(res.protonSessionId);
      } else {
        if (res.humanVerification) setProtonHv(res.humanVerification);
        else setProtonHv(null);
        if (res.totpRequired) setProtonTotpRequired(true);
      }
    } catch (e) {
      setProtonHv(null);
      setResult({ ok: false, error: (e as Error).message });
    } finally {
      setTesting(false);
    }
  };

  const save = async () => {
    let validated: Values;
    try {
      validated = await form.validateFields();
    } catch (err) {
      if (hitsAdvanced(err)) setAdvanced(true);
      return;
    }
    // 隐藏的字段（Graph / mail.com / Proton 账户的服务器设置等）validateFields 不一定返回，从 store 里补齐
    const values = { ...(form.getFieldsValue(true) as Values), ...validated };
    setSaving(true);
    try {
      const aliases = (values.aliases ?? [])
        .filter((a) => a?.email?.trim())
        .map((a) => ({ email: a.email.trim(), ...(a.name?.trim() ? { name: a.name.trim() } : {}) }));
      const body = {
        ...values,
        aliases,
        secret: values.secret || undefined,
        oauthClientId: values.oauthClientId || undefined,
        oauthRefreshToken: values.oauthRefreshToken || undefined,
        ...(protonSessionId ? { protonSessionId } : {}),
        ...(protonHv ? { protonHvToken: protonHv.token, protonHvMethod: protonHv.method } : {}),
        ...(protonTotp.trim() ? { protonTotp: protonTotp.trim() } : {}),
        ...(protonSessionToken.trim() ? { protonSessionToken: protonSessionToken.trim() } : {}),
        pollIntervalSec: values.pollIntervalSec || null,
      };
      if (account) await api(`/api/admin/accounts/${account.id}`, { method: 'PATCH', body });
      else await api('/api/admin/accounts', { method: 'POST', body });
      message.success(account ? t.accountForm.savedReconnecting : t.accountForm.addedSyncing);
      await qc.invalidateQueries({ queryKey: ['accounts'] });
      await qc.invalidateQueries({ queryKey: ['admin-accounts'] });
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.data) {
        if (e.data.humanVerification) {
          setProtonHv(e.data.humanVerification as ProtonHv);
          setResult({ ok: false, error: e.message, humanVerification: e.data.humanVerification as ProtonHv });
          return;
        }
        if (e.data.totpRequired) {
          setProtonHv(null);
          setProtonTotpRequired(true);
          setResult({ ok: false, error: e.message, totpRequired: true });
          return;
        }
      }
      setProtonHv(null);
      setResult({ ok: false, error: (e as Error).message });
      message.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const direct = account ? !isOAuth : mode === 'direct';
  const secretLabel = provider?.secretLabel ?? t.accountForm.password;

  return (
    <Modal
      // 打开动画结束后元素才可见，这时再滚动
      afterOpenChange={(opened) => opened && showHistory && historyRef.current?.scrollIntoView({ block: 'center' })}
      open={open}
      title={account ? t.accountForm.editTitle(account.email) : t.accountForm.addTitle}
      onCancel={onClose}
      width={720}
      destroyOnHidden
      styles={{
        body: {
          maxHeight: isMobile ? 'calc(100dvh - 228px - var(--sat) - var(--sab))' : 'calc(100dvh - 240px)',
          overflowY: 'auto',
          marginInline: -24,
          paddingInline: 24,
        },
      }}
      footer={
        direct || isOAuth ? (
          <Flex justify="space-between" gap={8} wrap>
            {direct ? (
              <Button icon={<ApiOutlined />} loading={testing} onClick={test}>
                {t.accountForm.testConnection}
              </Button>
            ) : (
              <span />
            )}
            <Space wrap>
              <Button onClick={onClose}>{t.common.cancel}</Button>
              <Button type="primary" loading={saving} onClick={save}>
                {account ? t.common.save : t.accountForm.add}
              </Button>
            </Space>
          </Flex>
        ) : (
          <Button onClick={onClose}>{t.common.cancel}</Button>
        )
      }
    >
      {!account && (
        <div className="choice-cards" role="radiogroup" aria-label={t.accountForm.method}>
          <MethodCard
            active={mode === 'direct'}
            icon={<KeyOutlined />}
            title={t.accountForm.direct}
            desc={t.accountForm.directDesc}
            onClick={() => setMode('direct')}
          />
          <MethodCard
            active={mode === 'oauth'}
            icon={<LinkOutlined />}
            title={t.accountForm.oauth}
            desc={t.accountForm.oauthDesc}
            onClick={() => setMode('oauth')}
          />
        </div>
      )}

      {!account && mode === 'oauth' && <OAuthPanel onConfigure={(p) => navigate(`/settings/oauth#${p}`)} />}
      {/* 切到 OAuth2 时表单只隐藏不卸载，切回来填过的内容还在 */}
      <div style={{ display: direct || isOAuth ? undefined : 'none' }}>
        <Form
          form={form}
          layout="vertical"
          className="account-form"
          requiredMark={false}
          onValuesChange={(changed) => {
            if ('proxyId' in changed || 'email' in changed || 'secret' in changed) {
              setProtonHv(null);
              setProtonSessionId(undefined);
            }
          }}
          initialValues={{
            provider: 'qq',
            protocol: 'imap',
            imapHost: 'imap.qq.com',
            imapPort: 993,
            imapSecure: true,
            smtpHost: 'smtp.qq.com',
            smtpPort: 465,
            smtpSecure: true,
            syncSinceDays: 90,
            pollIntervalSec: 0,
            proxyId: null,
            aliases: [],
          }}
        >
          <Form.Item name="provider" hidden>
            <Input />
          </Form.Item>
          <Form.Item name="protocol" hidden>
            <Input />
          </Form.Item>
          <Form.Item name="oauthClientId" hidden>
            <Input />
          </Form.Item>
          <Form.Item name="oauthRefreshToken" hidden>
            <Input />
          </Form.Item>
          {!isOAuth && hasDirectGraph && (
            <Form.Item name="secret" hidden>
              <Input />
            </Form.Item>
          )}

          {!account && (
            <Form.Item
              label={t.accountForm.quickInputLabel}
              validateStatus={quickError ? 'error' : undefined}
              help={quickError ?? t.accountForm.quickInputHint}
            >
              <Space.Compact style={{ width: '100%' }}>
                <Input
                  value={quickInput}
                  placeholder={t.accountForm.quickInputPlaceholder}
                  autoCapitalize="none"
                  autoComplete="off"
                  onChange={(e) => {
                    setQuickInput(e.target.value);
                    if (quickError) setQuickError(null);
                  }}
                  onPressEnter={(e) => {
                    e.preventDefault();
                    applyQuickFormat();
                  }}
                  onPaste={(e) => {
                    const pasted = e.clipboardData.getData('text');
                    if (pasted.includes('----') || pasted.includes('---')) {
                      e.preventDefault();
                      setQuickInput(pasted);
                      applyQuickFormat(pasted);
                    }
                  }}
                />
                <Button onClick={() => applyQuickFormat()}>{t.accountForm.quickInputApply}</Button>
              </Space.Compact>
            </Form.Item>
          )}

          {!account && (
            <Form.Item label={t.accountForm.provider}>
              <div className="provider-grid" role="radiogroup" aria-label={t.accountForm.provider}>
                {directProviders.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    role="radio"
                    aria-checked={p.id === providerId}
                    title={p.name}
                    className={`provider-tile${p.id === providerId ? ' is-active' : ''}`}
                    onClick={() => applyProvider(p.id)}
                  >
                    {providerIconDomain(p.id) ? (
                      <SenderAvatar address={null} name={p.name} size={18} iconDomain={providerIconDomain(p.id)} />
                    ) : (
                      <MailOutlined className="provider-tile-icon" />
                    )}
                    <span className="provider-tile-name">{p.name}</span>
                  </button>
                ))}
              </div>
            </Form.Item>
          )}

          {provider && !isOAuth && (
            <div className="provider-help">
              <InfoCircleOutlined />
              <span>
                {/* 编辑时没有服务商选择，在说明前标出是哪家 */}
                {account && <b>{t.accountForm.providerPrefix(provider.name)}</b>}
                {provider.help}
              </span>
            </div>
          )}
          {isOAuth && (
            <Alert
              type="success"
              showIcon
              title={t.accountForm.oauthConnected(OAUTH_META[oauthProviderOf(account!)].account)}
              description={t.accountForm.oauthConnectedDesc}
              style={{ marginBottom: 16 }}
            />
          )}

          {hasDirectGraph && !isOAuth && (
            <Alert
              type="info"
              showIcon
              title={t.accountForm.directGraphReady}
              description={t.accountForm.directGraphDesc(oauthClientId!)}
              action={
                <Button
                  size="small"
                  onClick={() => {
                    form.setFieldsValue({ oauthClientId: undefined, oauthRefreshToken: undefined, protocol: 'imap', provider: 'custom' });
                    setResult(null);
                  }}
                >
                  {t.accountForm.clearDirectGraph}
                </Button>
              }
              style={{ marginBottom: 16 }}
            />
          )}

          <div className="form-row">
            <Form.Item name="email" label={t.accountForm.email} rules={[{ required: true, type: 'email', message: t.accountForm.emailInvalid }]}>
              <Input placeholder="name@example.com" autoCapitalize="none" onBlur={onEmailBlur} autoComplete="off" disabled={isOAuth} />
            </Form.Item>
            {!isOAuth && !hasDirectGraph && (
              <Form.Item
                name="secret"
                label={secretLabel}
                rules={account ? [] : [{ required: true, message: t.accountForm.secretRequired(secretLabel) }]}
                tooltip={tip(t.accountForm.secretTip)}
              >
                <Input.Password autoComplete="new-password" placeholder={account ? t.accountForm.keepSecret : undefined} />
              </Form.Item>
            )}
          </div>
          {needsOAuth && (
            <Alert
              type="warning"
              showIcon
              title={t.accountForm.microsoftNeedsOAuth}
              action={
                <Button size="small" onClick={() => setMode('oauth')}>
                  {t.accountForm.useOAuth}
                </Button>
              }
              style={{ marginTop: -4, marginBottom: 16 }}
            />
          )}
          <div className="form-row">
            <Form.Item
              name="name"
              label={t.accountForm.name}
              rules={[{ required: true, message: t.accountForm.nameRequired }]}
              tooltip={tip(t.accountForm.nameTip)}
            >
              <Input placeholder={t.accountForm.namePlaceholder} />
            </Form.Item>
            <Form.Item name="displayName" label={t.accountForm.senderName} tooltip={tip(t.accountForm.senderNameTip)}>
              <Input placeholder={t.accountForm.senderNamePlaceholder} />
            </Form.Item>
          </div>

          <Form.Item label={t.accountForm.aliases} tooltip={tip(t.accountForm.aliasesTip)} extra={t.accountForm.aliasesHint}>
            <Form.List name="aliases">
              {(fields, { add, remove }) => (
                <Flex vertical gap={8}>
                  {fields.map((field) => (
                    <Flex key={field.key} gap={8} align="start" className="account-alias-row">
                      <Form.Item
                        name={[field.name, 'email']}
                        dependencies={['email', ...fields.filter((f) => f.name !== field.name).map((f) => ['aliases', f.name, 'email'])]}
                        style={{ flex: 1, marginBottom: 0 }}
                        rules={[
                          { required: true, type: 'email', message: t.accountForm.emailInvalid },
                          ({ getFieldValue }) => ({
                            validator(_, val) {
                              const v = String(val ?? '').trim().toLowerCase();
                              if (!v) return Promise.resolve();
                              const primary = String(getFieldValue('email') ?? '').trim().toLowerCase();
                              if (primary && v === primary) return Promise.reject(new Error(t.accountForm.aliasSameAsPrimary));
                              const all: Array<{ email?: string } | undefined> = getFieldValue('aliases') ?? [];
                              const dup = all.some((item, idx) => idx !== field.name && item?.email?.trim().toLowerCase() === v);
                              if (dup) return Promise.reject(new Error(t.accountForm.aliasDuplicate));
                              return Promise.resolve();
                            },
                          }),
                        ]}
                      >
                        <Input placeholder={t.accountForm.aliasEmailPlaceholder} autoCapitalize="none" autoComplete="off" />
                      </Form.Item>
                      <Form.Item name={[field.name, 'name']} style={{ flex: 1, marginBottom: 0 }}>
                        <Input placeholder={t.accountForm.aliasNamePlaceholder} maxLength={100} autoComplete="off" />
                      </Form.Item>
                      <Button type="text" danger icon={<DeleteOutlined />} aria-label={t.common.delete} onClick={() => remove(field.name)} />
                    </Flex>
                  ))}
                  <div>
                    <Button type="dashed" size="small" icon={<PlusOutlined />} onClick={() => add({ email: '', name: '' })}>
                      {t.accountForm.addAlias}
                    </Button>
                  </div>
                </Flex>
              )}
            </Form.List>
          </Form.Item>

          <ProxyField help={t.accountForm.proxyHelp} />

          <button type="button" className="form-advanced-toggle" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}>
            <RightOutlined className="form-advanced-caret" />
            {t.accountForm.advanced}
            <span className="form-advanced-hint">{hideServers ? t.accountForm.advancedHintGraph : t.accountForm.advancedHint}</span>
          </button>
          {/* 收起时只隐藏不卸载，字段值和校验都还在 */}
          <div className="form-advanced-body" hidden={!advanced}>
            <Form.Item
              name="username"
              label={t.accountForm.username}
              rules={[{ required: true, message: t.accountForm.usernameRequired }]}
              tooltip={tip(t.accountForm.usernameTip)}
            >
              <Input autoCapitalize="none" autoComplete="off" disabled={isOAuth} />
            </Form.Item>
            {/* Graph / mail.com 账户不用 IMAP/SMTP，服务器字段仍保留在表单里（隐藏），保存时原样带回 */}
            <Form.Item label={t.accountForm.imap} tooltip={tip(t.accountForm.imapTip)} hidden={hideServers}>
              <Flex gap={8} align="center" className="account-server-row">
                <Form.Item name="imapHost" noStyle rules={hideServers ? [] : [{ required: true, message: t.accountForm.imapHostRequired }]}>
                  <Input className="account-server-host" placeholder="imap.example.com" autoCapitalize="none" />
                </Form.Item>
                <Form.Item name="imapPort" noStyle rules={hideServers ? [] : [{ required: true, message: t.accountForm.imapPortRequired }]}>
                  <InputNumber className="account-server-port" min={1} max={65535} placeholder={t.accountForm.port} style={{ width: 96, flex: 'none' }} />
                </Form.Item>
                <Form.Item name="imapSecure" valuePropName="checked" noStyle>
                  <Checkbox style={{ flex: 'none' }}>SSL/TLS</Checkbox>
                </Form.Item>
              </Flex>
            </Form.Item>
            <Form.Item label={t.accountForm.smtp} tooltip={tip(t.accountForm.smtpTip)} hidden={hideServers}>
              <Flex gap={8} align="center" className="account-server-row">
                <Form.Item name="smtpHost" noStyle>
                  <Input className="account-server-host" placeholder="smtp.example.com" autoCapitalize="none" />
                </Form.Item>
                <Form.Item name="smtpPort" noStyle>
                  <InputNumber className="account-server-port" min={1} max={65535} placeholder={t.accountForm.port} style={{ width: 96, flex: 'none' }} />
                </Form.Item>
                <Form.Item name="smtpSecure" valuePropName="checked" noStyle>
                  <Checkbox style={{ flex: 'none' }}>SSL/TLS</Checkbox>
                </Form.Item>
              </Flex>
            </Form.Item>
            <div className="form-row" ref={historyRef}>
              <Form.Item name="syncSinceDays" label={t.accountForm.firstSync} tooltip={tip(t.accountForm.firstSyncTip)}>
                <HistoryRange />
              </Form.Item>
              <Form.Item name="pollIntervalSec" label={t.accountForm.pollInterval} tooltip={tip(hideServers ? t.accountForm.pollTipGraph : t.accountForm.pollTip)}>
                <Select
                  options={[
                    { value: 0, label: defaultPoll ? t.accountForm.defaultEvery(minutes(defaultPoll)) : t.accountForm.default },
                    ...POLL_OPTIONS.map((v) => ({ value: v, label: t.accountForm.every(minutes(v)) })),
                  ]}
                />
              </Form.Item>
            </div>
          </div>

          {isProton && (
            <Form.Item label={t.accountForm.protonForkLabel} style={{ marginTop: 12 }}>
              <Flex vertical gap={8}>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  {t.accountForm.protonForkDesc}
                </Typography.Text>
                <Space wrap>
                  <Button size="small" href="https://account.proton.me" target="_blank" rel="noopener noreferrer" icon={<LinkOutlined />}>
                    {t.accountForm.protonForkOpen}
                  </Button>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(PROTON_FORK_CMD);
                      } catch {
                        const ta = document.createElement('textarea');
                        ta.value = PROTON_FORK_CMD;
                        ta.style.position = 'fixed';
                        ta.style.opacity = '0';
                        document.body.appendChild(ta);
                        ta.select();
                        document.execCommand('copy');
                        ta.remove();
                      }
                      message.success(t.accountForm.protonForkCopied);
                    }}
                  >
                    {t.accountForm.protonForkCopyCmd}
                  </Button>
                </Space>
                <Input
                  value={protonSessionToken}
                  onChange={(e) => {
                    setProtonSessionToken(e.target.value);
                    setProtonHv(null);
                    setProtonSessionId(undefined);
                  }}
                  placeholder={t.accountForm.protonForkPlaceholder}
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                />
              </Flex>
            </Form.Item>
          )}

          {isProton && protonTotpRequired && (
            <Form.Item label={t.accountForm.protonTotpLabel}>
              <Input
                value={protonTotp}
                onChange={(e) => setProtonTotp(e.target.value)}
                placeholder={t.accountForm.protonTotpPlaceholder}
                maxLength={12}
                autoComplete="one-time-code"
              />
            </Form.Item>
          )}

          {protonHv && (
            <Alert
              type="warning"
              showIcon
              title={t.accountForm.protonHvTitle}
              description={
                <Flex vertical gap={10}>
                  <span>{t.accountForm.protonHvDesc}</span>
                  <Space wrap>
                    <Button type="primary" href={protonHv.webUrl} target="_blank" rel="noopener noreferrer" icon={<LinkOutlined />}>
                      {t.accountForm.protonHvOpen}
                    </Button>
                    <Button loading={testing} onClick={test}>
                      {t.accountForm.protonHvContinueTest}
                    </Button>
                    <Button loading={saving} onClick={save}>
                      {t.accountForm.protonHvContinueSave}
                    </Button>
                  </Space>
                </Flex>
              }
              style={{ marginTop: 16 }}
            />
          )}

          {result &&
            (result.ok ? (
              <Flex vertical gap={8} style={{ marginTop: 16 }}>
                <Alert
                  type="success"
                  showIcon
                  title={
                    result.proton
                      ? t.accountForm.protonOk(result.folders.length)
                      : result.mailcom
                        ? t.accountForm.mailcomOk(result.folders.length)
                        : result.graph
                          ? t.accountForm.graphOk(result.folders.length)
                          : t.accountForm.imapOk(result.folders.length, result.idle)
                  }
                />
                {result.smtp && (
                  <Alert
                    type={result.smtp.ok ? 'success' : 'warning'}
                    showIcon
                    title={result.smtp.ok ? t.accountForm.smtpOk : t.accountForm.smtpFailed(result.smtp.error)}
                  />
                )}
              </Flex>
            ) : !protonHv ? (
              <Alert type="error" showIcon title={t.accountForm.connectFailed} description={result.error} style={{ marginTop: 16 }} />
            ) : null)}
        </Form>
      </div>
    </Modal>
  );
}
