// AI investigation: the "AI investigation" tab of the case panel and its Settings card (backend/pti/ai.py).
import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Link} from '@astryxdesign/core/Link';
import {Token} from '@astryxdesign/core/Token';
import {Selector} from '@astryxdesign/core/Selector';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Divider} from '@astryxdesign/core/Divider';
import {Citation} from '@astryxdesign/core/Citation';
import {ChatToolCalls, type ChatToolCallItem} from '@astryxdesign/core/Chat';
import {List, ListItem} from '@astryxdesign/core/List';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {api, fmt, type AiConnectionTest, type AiModel, type AiProposal, type AiRun, type AiRunStatus,
  type AiRunSummary, type AiSettings, type CaseDetail} from './api';
import {StatusBadge, TierBadge} from './ui';
import {ActionBadge} from './FollowUp';
import {docsHref} from './Docs';

const RUN_STATUS: Record<AiRunStatus, {label: string; badge: 'neutral' | 'info' | 'success' | 'warning' | 'error'}> = {
  running: {label: 'Running', badge: 'info'}, done: {label: 'Proposal ready', badge: 'success'},
  failed: {label: 'Failed', badge: 'error'}, cancelled: {label: 'Cancelled', badge: 'warning'},
};
const usd = (v: number) => `$${v > 0 && v < 0.1 ? v.toFixed(4) : v.toFixed(2)}`;
const price = (m: {input: number; output: number}) => `$${m.input} / $${m.output}`;
const tokens = (u: AiRunSummary['usage']) => u.input_tokens + u.output_tokens + u.cache_write_tokens + u.cache_read_tokens;
const when = (iso: string | null) => iso ? new Date(iso + 'Z').toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'}) : '—';
const duration = (s: number | null) => s == null ? '—' : s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
const ms = (v?: number) => v == null ? undefined : v < 1000 ? `${v}ms` : `${(v / 1000).toFixed(1)}s`;
type Names = 'real' | 'alias';

/** The case panel tab: start a run (left, with the case's runs below), the selected run (right). */
export function AiTab({c, onRunning}: {c: CaseDetail; onRunning?: (running: boolean, count: number) => void}) {
  const [settings, setSettings] = useState<AiSettings | null>(null);
  const [model, setModel] = useState<string | null>(null);
  const [runs, setRuns] = useState<AiRunSummary[]>([]);
  const [sel, setSel] = useState<number | null>(null);
  const [run, setRun] = useState<AiRun | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const loadRuns = () => api.aiRuns(c.id).then(rs => { setRuns(rs); setSel(s => s ?? rs[0]?.id ?? null); return rs; });
  useEffect(() => {
    api.aiSettings().then(s => { setSettings(s); setModel(m => m ?? s.models[0]?.name ?? null); }).catch(e => setErr(String(e.message ?? e)));
    setSel(null); setRun(null); loadRuns().catch(e => setErr(String(e.message ?? e)));
  }, [c.id]);
  useEffect(() => { onRunning?.(runs.some(r => r.status === 'running'), runs.length); }, [runs]);
  // the runs list, polled while any run is going (not only the selected one), so badges and the button follow
  const anyRunning = runs.some(r => r.status === 'running');
  useEffect(() => {
    if (!anyRunning) return;
    const timer = setInterval(() => { loadRuns().catch(() => {}); }, 2000);
    return () => clearInterval(timer);
  }, [anyRunning, c.id]);
  // the selected run, polled while it is going
  useEffect(() => {
    if (sel == null) { setRun(null); return; }
    let alive = true, timer: ReturnType<typeof setTimeout> | undefined;
    const tick = () => api.aiRun(sel).then(r => {
      if (!alive) return;
      setRun(r);
      if (r.status === 'running') timer = setTimeout(tick, 1000);
      else loadRuns();
    }).catch(e => alive && setErr(String(e.message ?? e)));
    tick();
    return () => { alive = false; clearTimeout(timer); };
  }, [sel]);
  const start = async () => {
    if (!model) return;
    setBusy(true); setErr(null);
    try { const r = await api.startAiRun(c.id, model); await loadRuns(); setSel(r.id); }
    catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  const going = runs.some(r => r.status === 'running');
  const options = (settings?.models ?? []).map(m => ({value: m.name, label: `${m.name} · ${price(m)}`}));
  const configured = settings && (settings.token_set || settings.token_from_env);
  const number = (id: number) => runs.length - runs.findIndex(r => r.id === id);
  return (
    <HStack gap={5} vAlign="start">
      <div style={{width: 340, flexShrink: 0}}>
        <VStack gap={3}>
          <Card padding={3}>
            <VStack gap={2}>
              <Text weight="semibold">New run</Text>
              {settings && !options.length
                ? <Text type="supporting" color="secondary">Add the gateway's models and their prices under AI investigation in <Link href="#settings">Settings</Link>.</Text>
                : <Selector label="Model" value={model} options={options} onChange={setModel} width="100%" />}
              {settings && !configured && <Text type="supporting" color="secondary">No gateway configured yet: set it in <Link href="#settings">Settings</Link>.</Text>}
              <Button variant="primary" label="Investigate with AI" isLoading={busy} isDisabled={!model || going} onClick={start} />
              <Text type="supporting" color="secondary">The agent reads this case with names replaced by aliases and proposes a
                verdict. Nothing changes on the case. <Link href={docsHref('ai-investigation')}>What is sent out</Link></Text>
            </VStack>
          </Card>
          {err && <Banner status="error" title="AI investigation" description={err} />}
          <Text weight="semibold">Runs of this case ({runs.length})</Text>
          {runs.length > 0 ? (
            <List hasDividers density="compact">
              {runs.map(r => (
                <ListItem key={r.id} isSelected={r.id === sel} onClick={() => setSel(r.id)}
                  label={`Run ${number(r.id)} · ${r.model}`}
                  description={`${when(r.started_at)} · ${usd(r.cost)} · ${r.tool_call_count} tool${r.tool_call_count === 1 ? "" : "s"}`}
                  endContent={<VStack gap={0.5} hAlign="end">
                    {r.verdict && <StatusBadge status={r.verdict} />}
                    {r.status !== 'done' && <Badge variant={RUN_STATUS[r.status].badge} label={RUN_STATUS[r.status].label} />}
                  </VStack>} />
              ))}
            </List>
          ) : <Text type="supporting" color="secondary">No run yet.</Text>}
          {runs.length > 0 && <Text type="supporting" color="secondary">Run the same case on another model to compare verdicts and cost.</Text>}
        </VStack>
      </div>
      <div style={{flex: 1, minWidth: 0}}>
        {run ? <RunDetail run={run} n={number(run.id)} c={c} onCancelled={setRun} /> : sel != null ? <Spinner /> : null}
      </div>
    </HStack>
  );
}

function RunDetail({run, n, c, onCancelled}: {run: AiRun; n: number; c: CaseDetail; onCancelled: (r: AiRun) => void}) {
  const [names, setNames] = useState<Names>('real');
  const [cancelling, setCancelling] = useState(false);
  useEffect(() => setCancelling(false), [run.id]);
  const calls: ChatToolCallItem[] = run.tool_calls.map((t, i) => ({
    key: String(i), name: t.name, target: target(t, names), duration: ms(t.ms), stats: t.summary && !t.is_error ? t.summary : undefined,
    status: t.is_error ? 'error' : 'complete', errorMessage: t.is_error ? t.summary : undefined,
  }));
  const proposal = names === 'real' ? run.proposal : run.proposal_sent;
  const cancel = () => { setCancelling(true); api.cancelAiRun(run.id).then(onCancelled).catch(() => setCancelling(false)); };
  return (
    <VStack gap={4}>
      <HStack gap={2} vAlign="center" hAlign="between" wrap="wrap">
        <HStack gap={2} vAlign="center">
          <Heading level={4} accessibilityLevel={3}>Run {n} · {run.model}</Heading>
          <Badge variant={RUN_STATUS[run.status].badge} label={RUN_STATUS[run.status].label} />
        </HStack>
        <SegmentedControl label="Names shown" size="sm" value={names} onChange={v => setNames(v as Names)}>
          <SegmentedControlItem value="real" label="Real names" />
          <SegmentedControlItem value="alias" label="As sent to the model" />
        </SegmentedControl>
      </HStack>
      {run.status === 'running' && (
        <Card padding={3}>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Spinner size="sm" />
            <Text weight="semibold">Investigating with {run.model}…</Text>
            <Text type="supporting" color="secondary">
              {run.tool_calls.length} tool calls · {fmt(tokens(run.usage))} tokens so far · ≈ {usd(run.cost)}
            </Text>
            <Button size="sm" variant="ghost" label={cancelling ? 'Cancelling…' : 'Cancel run'} isDisabled={cancelling} onClick={cancel} />
          </HStack>
        </Card>
      )}
      {run.status === 'failed' && <Banner status="error" collapsible={false} title="The run failed" description={run.error ?? undefined} />}
      {run.status === 'cancelled' && <Banner status="warning" collapsible={false} title="The run was cancelled" description="Its usage so far is kept below." />}
      {proposal && <Proposal p={proposal} c={c} />}
      {proposal && <Text type="supporting" color="secondary">The proposal is read-only: to act on it, set the status and follow-up actions on the Case tab.</Text>}
      <Divider />
      <Text weight="semibold">Usage</Text>
      <MetadataList columns={3}>
        <MetadataListItem label="Model">{run.model}</MetadataListItem>
        <MetadataListItem label="Cost">{usd(run.cost)}</MetadataListItem>
        <MetadataListItem label="Duration">{duration(run.duration_s)}</MetadataListItem>
        <MetadataListItem label="Input tokens">{fmt(run.usage.input_tokens)}</MetadataListItem>
        <MetadataListItem label="Output tokens">{fmt(run.usage.output_tokens)}</MetadataListItem>
        <MetadataListItem label="Tool calls">{run.tool_calls.length}</MetadataListItem>
        <MetadataListItem label="Cache read">{fmt(run.usage.cache_read_tokens)}</MetadataListItem>
        <MetadataListItem label="Cache write">{fmt(run.usage.cache_write_tokens)}</MetadataListItem>
        <MetadataListItem label="Price used">{price(run.price)} per 1M</MetadataListItem>
      </MetadataList>
      {calls.length > 0 && <ChatToolCalls calls={run.status === 'running' ? [...calls, {key: 'next', name: 'model', target: 'thinking…', status: 'running'}] : calls}
        label={`${calls.length} tool call${calls.length === 1 ? '' : 's'}`} defaultIsExpanded />}
    </VStack>
  );
}

/** What a tool call was about: its arguments, in real names or as the model wrote them. */
function target(t: AiRun['tool_calls'][number], names: Names): string | undefined {
  if (t.name === 'submit_proposal') return undefined;
  const args = names === 'real' ? t.input_real : t.input;
  const text = Object.entries(args ?? {}).map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`).join(' · ');
  return text || undefined;
}

function Proposal({p, c}: {p: AiProposal; c: CaseDetail}) {
  return (
    <VStack gap={3}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text weight="semibold">Proposed verdict</Text>
        <StatusBadge status={p.verdict} />
        <Badge variant="info" label={`Confidence ${p.confidence}%`} />
        <Text type="supporting" color="secondary">Priority</Text>
        <TierBadge tier={p.priority} />
        {p.priority !== c.tier && <Text type="supporting" color="secondary">(now {c.tier})</Text>}
      </HStack>
      <VStack gap={1}>
        <Text weight="semibold">Reasoning</Text>
        <div style={{whiteSpace: 'pre-wrap'}}><Text>{p.reasoning}</Text></div>
        {p.sources.length > 0 && <HStack gap={1} wrap="wrap">
          {p.sources.map((s, i) => <Citation key={`${s.url}-${i}`} number={i + 1} source={safeSource(s)} />)}
        </HStack>}
      </VStack>
      {p.followups.length > 0 && <VStack gap={2}>
        <Text weight="semibold">Follow-up per indicator</Text>
        {p.followups.map((f, i) => (
          <VStack key={i} gap={0.5}>
            <HStack gap={2} vAlign="center" wrap="wrap">
              <ActionBadge action={f.action} />
              <Token size="sm" label={`${f.kind ? `${f.kind}: ` : ''}${f.value}`} />
            </HStack>
            {f.why && <Text type="supporting" color="secondary">{f.why}</Text>}
          </VStack>
        ))}
      </VStack>}
      {p.open_questions.length > 0 && <VStack gap={1}>
        <Text weight="semibold">Open questions</Text>
        {p.open_questions.map((q, i) => <Text key={i} type="supporting">{i + 1}. {q}</Text>)}
      </VStack>}
    </VStack>
  );
}

/** A source link from the model: only http(s) URLs are made clickable. */
const safeSource = (s: {title: string; url: string}) => ({title: s.title || s.url, url: /^https?:\/\//i.test(s.url) ? s.url : undefined});

const AUTH_OPTIONS = [
  {value: 'bearer', label: 'Authorization: Bearer (ANTHROPIC_AUTH_TOKEN)'},
  {value: 'x-api-key', label: 'x-api-key (ANTHROPIC_API_KEY)'},
];
type ModelRow = {name: string; input: string; output: string};

/** Settings card: gateway, token and the models with their prices. */
export function AiSettingsCard({onMessage}: {onMessage: (m: {ok: boolean; text: string}) => void}) {
  const [s, setS] = useState<AiSettings | null>(null);
  const [base, setBase] = useState('');
  const [token, setToken] = useState('');
  const [header, setHeader] = useState<string>('bearer');
  const [rows, setRows] = useState<ModelRow[]>([]);
  const [test, setTest] = useState<AiConnectionTest | {error: string} | null>(null);
  const [testing, setTesting] = useState(false);
  const fail = (e: any) => onMessage({ok: false, text: String(e.message ?? e)});
  const load = (x: AiSettings) => { setS(x); setBase(x.base_url); setToken(''); setHeader(x.auth_header);
    setRows(x.models.map(m => ({name: m.name, input: String(m.input), output: String(m.output)}))); };
  useEffect(() => { api.aiSettings().then(load).catch(fail); }, []);
  if (!s) return null;
  const models: AiModel[] = rows.filter(r => r.name.trim()).map(r => ({name: r.name.trim(), input: Number(r.input) || 0, output: Number(r.output) || 0}));
  const save = () => api.saveAiSettings({base_url: base, auth_header: header, models, ...(token ? {token} : {})})
    .then(x => { load(x); onMessage({ok: true, text: 'AI settings saved'}); }).catch(fail);
  const runTest = () => { setTesting(true); setTest(null);
    api.testAi().then(setTest).catch(e => setTest({error: String(e.message ?? e)})).finally(() => setTesting(false)); };
  const set = (i: number, k: keyof ModelRow, v: string) => setRows(rows.map((r, j) => j === i ? {...r, [k]: v} : r));
  return (
    <Card>
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={2}>AI investigation</Heading>
        <Text color="secondary">The agent calls an Anthropic-format endpoint, such as the company AI gateway. Left empty, the tool uses
          ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN (or ANTHROPIC_API_KEY) from the environment, like Claude Code. The TLS
          verification setting below applies to these calls too. <Link href={docsHref('ai-investigation')}>How it works</Link></Text>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <TextInput label="Gateway base URL" width={380} value={base} onChange={setBase}
            placeholder={s.env_base_url ? `${s.env_base_url} (from ANTHROPIC_BASE_URL)` : 'https://ai-gateway.example'} />
          <TextInput type="password" label="Auth token" width={260} value={token} onChange={setToken}
            placeholder={s.token_set ? '•••••••• saved' : s.token_from_env ? 'from the environment' : 'not set'} />
          {s.token_set && <Button variant="ghost" label="Remove token"
            onClick={() => api.saveAiSettings({token: ''}).then(load).catch(fail)} />}
        </HStack>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <Selector label="Send the token as" value={header} options={AUTH_OPTIONS} onChange={v => v && setHeader(v)} width={380} />
          <Button label="Test connection" isLoading={testing} onClick={runTest} />
        </HStack>
        {test && ('error' in test
          ? <Banner status="error" title="Could not test" description={test.error} />
          : <VStack gap={1}>
              <HStack><Badge variant={test.ok ? 'success' : 'error'}
                label={`${test.ok ? 'Connected' : 'Not all models answered'} · ${test.models.filter(m => m.ok).length} of ${test.models.length} models answered`} /></HStack>
              {test.models.filter(m => !m.ok).map(m => <Text key={m.name} type="supporting" color="secondary">{m.name}: {m.error}</Text>)}
            </VStack>)}
        <Text weight="semibold">Models and prices (USD per 1M tokens)</Text>
        <Text type="supporting" color="secondary">Enter the price you pay; it is only used to estimate cost. Cache reads are counted at 0.1× and cache writes at 1.25× the input price. Test connection uses saved settings.</Text>
        <HStack gap={2}>
          <span style={{width: 260}}><Text type="supporting" weight="semibold">Model (as the gateway names it)</Text></span>
          <span style={{width: 110}}><Text type="supporting" weight="semibold">Input $</Text></span>
          <span style={{width: 110}}><Text type="supporting" weight="semibold">Output $</Text></span>
        </HStack>
        {rows.map((r, i) => (
          <HStack key={i} gap={2} vAlign="center">
            <TextInput label="Model" isLabelHidden width={260} value={r.name} onChange={v => set(i, 'name', v)} />
            <TextInput label="Input price" isLabelHidden width={110} value={r.input} onChange={v => set(i, 'input', v)} />
            <TextInput label="Output price" isLabelHidden width={110} value={r.output} onChange={v => set(i, 'output', v)} />
            <Button variant="ghost" label="Remove" onClick={() => setRows(rows.filter((_, j) => j !== i))} />
          </HStack>
        ))}
        <HStack><Button label="Add model" onClick={() => setRows([...rows, {name: '', input: '', output: ''}])} /></HStack>
        <HStack><Button variant="primary" label="Save AI settings" onClick={save} /></HStack>
      </VStack>
    </Card>
  );
}
