// AI investigation: the "AI investigation" tab of the case panel and its Settings card (backend/pti/ai.py).
import type React from 'react';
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
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {Citation} from '@astryxdesign/core/Citation';
import {ChatToolCalls, type ChatToolCallItem} from '@astryxdesign/core/Chat';
import {List, ListItem} from '@astryxdesign/core/List';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Dialog, DialogHeader} from '@astryxdesign/core/Dialog';
import {TextArea} from '@astryxdesign/core/TextArea';
import {ACTIONS, api, fmt, type Action, type AiConnectionTest, type AiSearchTest, type AiDecision, type AiEdits, type AiModel, type AiProposal,
  type AiRun, type AiRunStatus, type AiRunSummary, type AiSettings, type AiWebSearch, type AiMonthUsage, type AiModelUsage, type AiPending, type CaseDetail,
  type Status} from './api';
import {Reasoning, STATUS_OPTIONS, StatusBadge, TierBadge} from './ui';
import {ActionBadge} from './FollowUp';
import {docsHref} from './Docs';

const RUN_STATUS: Record<AiRunStatus, {label: string; badge: 'neutral' | 'info' | 'success' | 'warning' | 'error'}> = {
  running: {label: 'Running', badge: 'info'}, done: {label: 'Proposal ready', badge: 'success'},
  failed: {label: 'Failed', badge: 'error'}, cancelled: {label: 'Cancelled', badge: 'warning'},
  stopped: {label: 'Stopped', badge: 'warning'}, waiting: {label: 'Waiting', badge: 'neutral'},
  skipped: {label: 'Not started', badge: 'neutral'},
};
export const usd = (v: number) => `$${v > 0 && v < 0.1 ? v.toFixed(4) : v.toFixed(2)}`;
export const price = (m: {input: number; output: number}) => `$${m.input} / $${m.output}`;
const tokens = (u: AiRunSummary['usage']) => u.input_tokens + u.output_tokens + u.cache_write_tokens + u.cache_read_tokens;
const when = (iso: string | null) => iso ? new Date(iso + 'Z').toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'}) : '—';
const duration = (s: number | null) => s == null ? '—' : s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
const DECISION: Record<AiDecision['kind'], {label: string; badge: 'success' | 'info' | 'neutral'}> = {
  accepted: {label: 'Accepted', badge: 'success'}, edited: {label: 'Edited', badge: 'info'}, rejected: {label: 'Rejected', badge: 'neutral'},
};
const ms = (v?: number) => v == null ? undefined : v < 1000 ? `${v}ms` : `${(v / 1000).toFixed(1)}s`;
type Names = 'real' | 'alias';
/** Running, or waiting for its turn in a batch. */
const isGoing = (r: {status: AiRunStatus}) => r.status === 'running' || r.status === 'waiting';

/** This month's spend against the budget. */
function SpendBar({u, label}: {u: AiMonthUsage; label: string}) {
  const amount = `${usd(u.spent_usd)} of ${usd(u.budget_usd)}`;
  return (
    <VStack gap={1}>
      <HStack hAlign="between" gap={2}><Text>{label}</Text><Text color="secondary">{amount}</Text></HStack>
      <ProgressBar label={`${label}: ${amount}`} isLabelHidden value={Math.min(u.spent_usd, u.budget_usd)}
        max={u.budget_usd || 1} variant={u.over_budget ? 'error' : 'neutral'} />
    </VStack>
  );
}

/** The case panel tab, top to bottom: start a run, the case's runs, the selected run. */
export function AiTab({c, startRun, onRunning, onCaseChanged}: {c: CaseDetail; startRun?: number; onRunning?: (running: boolean, count: number) => void;
  onCaseChanged?: () => void}) {
  const [settings, setSettings] = useState<AiSettings | null>(null);
  const [model, setModel] = useState<string | null>(null);
  const [runs, setRuns] = useState<AiRunSummary[]>([]);
  const [sel, setSel] = useState<number | null>(null);
  const [run, setRun] = useState<AiRun | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [usage, setUsage] = useState<AiMonthUsage | null>(null);
  const loadUsage = () => api.aiUsage().then(setUsage).catch(() => {});
  const loadRuns = () => api.aiRuns(c.id).then(rs => { setRuns(rs); setSel(s => s ?? rs.find(r => r.id === startRun)?.id ?? rs[0]?.id ?? null); return rs; });
  useEffect(() => {
    api.aiSettings().then(s => { setSettings(s); setModel(m => m ?? s.models[0]?.name ?? null); }).catch(e => setErr(String(e.message ?? e)));
    setSel(null); setRun(null); loadRuns().catch(e => setErr(String(e.message ?? e)));
  }, [c.id]);
  useEffect(() => { onRunning?.(runs.some(isGoing), runs.length); }, [runs]);
  // this month's spend, again whenever a run starts or ends
  const runningCount = runs.filter(isGoing).length;
  useEffect(() => { loadUsage(); }, [c.id, runningCount]);
  // the runs list, polled while any run is going (not only the selected one), so badges and the button follow
  const anyRunning = runs.some(isGoing);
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
      if (isGoing(r)) timer = setTimeout(tick, 1000);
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
  const going = runs.some(isGoing);
  const options = (settings?.models ?? []).map(m => ({value: m.name, label: `${m.name} · ${price(m)}`}));
  const configured = settings && (settings.token_set || settings.token_from_env);
  const number = (id: number) => runs.length - runs.findIndex(r => r.id === id);
  return (
    <VStack gap={4}>
      <Card padding={3}>
        <VStack gap={2}>
          <Text weight="semibold">New run</Text>
          {settings && !options.length
            ? <Text type="supporting" color="secondary">Add the gateway's models and their prices under AI investigation in <Link href="#settings">Settings</Link>.</Text>
            : (
              <HStack gap={2} vAlign="end" wrap="wrap">
                <Selector label="Model" value={model} options={options} onChange={setModel} width={360} />
                <Button variant="primary" label="Investigate with AI" isLoading={busy} isDisabled={!model || going || !!usage?.over_budget} onClick={start} />
              </HStack>
            )}
          {settings && !configured && <Text type="supporting" color="secondary">No gateway configured yet: set it in <Link href="#settings">Settings</Link>.</Text>}
          {usage && <div style={{maxWidth: 480}}><SpendBar u={usage} label="Spent this month" /></div>}
          {usage?.over_budget && <Text type="supporting" color="secondary">This month's budget is used up: raise
            the monthly budget in <Link href="#settings">Settings</Link> or wait for next month.</Text>}
          <Text type="supporting" color="secondary">The agent reads this case with names replaced by aliases and proposes a
            verdict. Nothing changes on the case. <Link href={docsHref('data', 'what-an-ai-investigation-sends')}>What is sent out</Link></Text>
        </VStack>
      </Card>
      {err && <Banner status="error" title="AI investigation" description={err} />}
      <VStack gap={2}>
        <Text weight="semibold">Runs of this case ({runs.length})</Text>
        {runs.length > 0 ? (
          <List hasDividers density="compact">
            {runs.map(r => (
              <ListItem key={r.id} isSelected={r.id === sel} onClick={() => setSel(r.id)}
                label={`Run ${number(r.id)} · ${r.model}`}
                description={`#${r.id} · ${when(r.started_at)} · ${usd(r.cost)} · ${r.tool_call_count} tool${r.tool_call_count === 1 ? "" : "s"}`}
                endContent={<HStack gap={1} vAlign="center">
                  {r.verdict && <StatusBadge status={r.verdict} />}
                  {r.decision && <Badge variant={DECISION[r.decision.kind].badge} label={DECISION[r.decision.kind].label} />}
                  {r.status !== 'done' && <Badge variant={RUN_STATUS[r.status].badge} label={RUN_STATUS[r.status].label} />}
                </HStack>} />
            ))}
          </List>
        ) : <Text type="supporting" color="secondary">No run yet.</Text>}
        {runs.length > 0 && <Text type="supporting" color="secondary">Run the same case on another model to compare verdicts and cost.</Text>}
      </VStack>
      {(run || sel != null) && <Divider />}
      {run ? <RunDetail run={run} n={number(run.id)} c={c} onCancelled={setRun}
        onDecided={r => { setRun(r); loadRuns(); if (r.decision?.kind !== 'rejected') onCaseChanged?.(); }} />
        : sel != null ? <Spinner /> : null}
    </VStack>
  );
}

function RunDetail({run, n, c, onCancelled, onDecided}: {run: AiRun; n: number; c: CaseDetail; onCancelled: (r: AiRun) => void;
  onDecided: (r: AiRun) => void}) {
  const [names, setNames] = useState<Names>('real');
  const [cancelling, setCancelling] = useState(false);
  useEffect(() => setCancelling(false), [run.id]);
  const calls: ChatToolCallItem[] = run.tool_calls.map((t, i) => ({
    key: String(i), name: t.server ? `${t.name} (gateway)` : t.name, target: target(t, names), duration: ms(t.ms ?? undefined),
    stats: t.summary && !t.is_error ? t.summary + (t.results?.length ? ` · ${t.results.map(r => r.url).slice(0, 3).join(', ')}` : '') : undefined,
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
      {run.status === 'waiting' && (
        <Card padding={3}>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Text weight="semibold">Waiting for its turn</Text>
            <Text type="supporting" color="secondary">This case is one of several being investigated.</Text>
            <Button size="sm" variant="ghost" label={cancelling ? 'Cancelling…' : 'Cancel run'} isDisabled={cancelling} onClick={cancel} />
          </HStack>
        </Card>
      )}
      {run.status === 'skipped' && <Banner status="info" collapsible={false} title="The run was not started" description={run.error ?? undefined} />}
      {run.status === 'failed' && <Banner status="error" collapsible={false} title="The run failed" description={run.error ?? undefined} />}
      {run.status === 'stopped' && <Banner status="warning" collapsible={false} title="Token cap reached"
        description={`${run.error ?? ''} Its usage is kept below; raise the token cap per run in Settings to let runs go further.`} />}
      {run.status === 'cancelled' && <Banner status="warning" collapsible={false} title="The run was cancelled" description="Its usage so far is kept below." />}
      {run.warnings?.length > 0 && <Banner status="warning" collapsible={false} title="Warning"
        description={run.warnings.join(' ')} />}
      {proposal && <Proposal p={proposal} c={c} />}
      {run.decision ? <DecisionView d={run.decision} />
        : run.status === 'done' && run.proposal && <Decide run={run} p={run.proposal} onDecided={onDecided} />}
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
        {run.web_searches > 0 && <MetadataListItem label="Gateway web searches">{run.web_searches} (the provider's search fee is not in the cost)</MetadataListItem>}
        {run.search && <MetadataListItem label="Search requests">{run.search.model} · {fmt(tokens(run.search.usage))} tokens · {usd(run.search.cost)} (in the totals)</MetadataListItem>}
      </MetadataList>
      {calls.length > 0 && <ChatToolCalls calls={run.status === 'running' ? [...calls, {key: 'next', name: 'model', target: 'thinking…', status: 'running'}] : calls}
        label={`${calls.length} tool call${calls.length === 1 ? '' : 's'}`} defaultIsExpanded />}
    </VStack>
  );
}

/** Accept / Edit… / Reject… under a proposal that is not decided yet; `brief` and `more` for a list of proposals. */
export function Decide({run, p, onDecided, brief = false, more}: {run: AiRun | AiPending; p: AiProposal; onDecided: (r: AiRun) => void;
  brief?: boolean; more?: React.ReactNode}) {
  const [dialog, setDialog] = useState<'edit' | 'reject' | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const size = brief ? 'sm' : 'md';
  useEffect(() => { setDialog(null); setErr(null); }, [run.id]);
  const decide = async (body: Parameters<typeof api.decideAiRun>[1]) => {
    setBusy(true); setErr(null);
    try { const r = await api.decideAiRun(run.id, {...body, confirm: run.case_changed}); setDialog(null); onDecided(r); }
    catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <VStack gap={2}>
      {run.case_changed && <Banner status="warning" collapsible={false} title="The case changed since this run started"
        description="Someone set a status or wrote a note after the agent read the case. Check the Case tab before you accept." />}
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Button size={size} variant={brief ? 'secondary' : 'primary'} label={run.case_changed ? 'Accept anyway' : 'Accept'} isLoading={busy && !dialog}
          onClick={() => decide({decision: 'accept'})} />
        <Button size={size} variant={brief ? 'ghost' : 'secondary'} label="Edit…" onClick={() => setDialog('edit')} />
        <Button size={size} variant="ghost" label="Reject…" onClick={() => setDialog('reject')} />
        {more}
        {!brief && <Text type="supporting" color="secondary">Accept sets the status and follow-up actions, marked AI-assisted.</Text>}
      </HStack>
      {err && !dialog && <Banner status="error" title="Could not decide" description={err} />}
      <EditDialog key={`edit-${run.id}`} p={p} isOpen={dialog === 'edit'} busy={busy} err={err} onClose={() => setDialog(null)}
        onSave={edits => decide({decision: 'edit', edits})} />
      <RejectDialog key={`reject-${run.id}`} isOpen={dialog === 'reject'} busy={busy} err={err} onClose={() => setDialog(null)}
        onSave={reason => decide({decision: 'reject', reason})} />
    </VStack>
  );
}

const SKIP = 'skip';
const FOLLOWUP_OPTIONS = [...ACTIONS.map(value => ({value, label: value})), {value: SKIP, label: "Don't set"}];

/** Change the proposal's verdict, note and follow-up actions, then accept the edited version. */
function EditDialog({p, isOpen, busy, err, onClose, onSave}: {p: AiProposal; isOpen: boolean; busy: boolean; err: string | null;
  onClose: () => void; onSave: (edits: AiEdits) => void}) {
  const [verdict, setVerdict] = useState<Status>(p.verdict);
  const [note, setNote] = useState(p.reasoning);
  const [actions, setActions] = useState<string[]>(p.followups.map(f => f.action));
  const save = () => onSave({verdict, note,
    followups: p.followups.flatMap((f, i) => actions[i] === SKIP ? [] : [{kind: f.kind, value: f.value, action: actions[i] as Action}])});
  return (
    <Dialog isOpen={isOpen} onOpenChange={o => !o && onClose()} width={640} purpose="form" padding={5}>
      <VStack gap={4}>
        <DialogHeader title="Edit the proposal" onOpenChange={o => !o && onClose()}
          subtitle="Saving applies your version to the case, marked AI-assisted; the run keeps which fields you changed." />
        <Selector label="Verdict" value={verdict} options={STATUS_OPTIONS} onChange={v => v && setVerdict(v as Status)} width={260} />
        <TextArea label="Note (the agent's reasoning)" value={note} onChange={setNote} />
        {p.followups.length > 0 && <VStack gap={2}>
          <Text weight="semibold">Follow-up per indicator</Text>
          {p.followups.map((f, i) => (
            <HStack key={i} gap={2} vAlign="center" wrap="wrap">
              <Selector label={`Action for ${f.value}`} isLabelHidden value={actions[i]} options={FOLLOWUP_OPTIONS} width={170}
                onChange={v => v && setActions(actions.map((a, j) => j === i ? v : a))} />
              <Token size="sm" label={`${f.kind ? `${f.kind}: ` : ''}${f.value}`} />
            </HStack>
          ))}
        </VStack>}
        {err && <Banner status="error" collapsible={false} title="Could not save" description={err} />}
        <HStack gap={2} hAlign="end">
          <Button variant="ghost" label="Cancel" onClick={onClose} />
          <Button variant="primary" label="Accept edited version" isLoading={busy} onClick={save} />
        </HStack>
      </VStack>
    </Dialog>
  );
}

function RejectDialog({isOpen, busy, err, onClose, onSave}: {isOpen: boolean; busy: boolean; err: string | null;
  onClose: () => void; onSave: (reason: string) => void}) {
  const [reason, setReason] = useState('');
  return (
    <Dialog isOpen={isOpen} onOpenChange={o => !o && onClose()} width={520} purpose="form" padding={5}>
      <VStack gap={4}>
        <DialogHeader title="Reject the proposal" onOpenChange={o => !o && onClose()} subtitle="The case stays as it is." />
        <TextArea label="Why?" value={reason} onChange={setReason} placeholder="e.g. The domain is the customer's own CDN" />
        {err && <Banner status="error" collapsible={false} title="Could not save" description={err} />}
        <HStack gap={2} hAlign="end">
          <Button variant="ghost" label="Cancel" onClick={onClose} />
          <Button variant="primary" label="Reject" isLoading={busy} isDisabled={!reason.trim()} onClick={() => onSave(reason)} />
        </HStack>
      </VStack>
    </Dialog>
  );
}

/** The decision taken on a run. */
function DecisionView({d}: {d: AiDecision}) {
  const e = d.edits;
  return (
    <Card padding={3}>
      <VStack gap={2}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Badge variant={DECISION[d.kind].badge} label={DECISION[d.kind].label} />
          <Text type="supporting" color="secondary">{d.by} · {when(d.at)}</Text>
        </HStack>
        {d.reason && <Text type="supporting">Reason: {d.reason}</Text>}
        {e?.verdict && <HStack gap={2} vAlign="center" wrap="wrap"><Text type="supporting">Verdict changed:</Text>
          <StatusBadge status={e.verdict.from as Status} /><Text type="supporting">→</Text><StatusBadge status={e.verdict.to as Status} /></HStack>}
        {e?.note && <Text type="supporting">Note changed: {e.note.to || '(empty)'}</Text>}
        {e?.followups?.map(f => <Text key={f.value} type="supporting">Follow-up {f.value}: {f.from ?? 'not set'} → {f.to ?? 'not set'}</Text>)}
        {d.applied && d.applied.skipped.length > 0 && <Text type="supporting" color="secondary">
          Reference only, not applied (not an indicator of the case): {d.applied.skipped.map(f => `${f.value} (${f.action})`).join(', ')}</Text>}
      </VStack>
    </Card>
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
        <Text type="supporting" color="secondary">Priority</Text>
        <TierBadge tier={p.priority} />
        {p.priority !== c.tier && <Text type="supporting" color="secondary">(now {c.tier})</Text>}
      </HStack>
      <VStack gap={1}>
        <Text weight="semibold">Reasoning</Text>
        <Reasoning text={p.reasoning} />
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
const SEARCH_OPTIONS: {value: AiWebSearch; label: string}[] = [
  {value: 'gateway', label: 'Gateway web search, run by the search model'},
  {value: 'ddgs', label: 'DuckDuckGo metasearch via the system proxy (ddgs)'},
  {value: 'searxng', label: 'SearXNG instance'},
  {value: 'none', label: 'No web search'},
];
const REFUSED = 'Only public indicators (internet IPs, external domains, URLs, hashes) and threat names are searched; queries with internal values are refused before anything is sent.';
const SEARCH_HELP: Record<AiWebSearch, string> = {
  gateway: `${REFUSED} Every model can search: each search is a separate gateway request to the search model (by default the investigating model itself, as Claude Code does) with only the server-side search tool; its tokens and cost count in the run.`,
  ddgs: `${REFUSED} Needs the optional ddgs package (pip install 'pti[search]').`,
  searxng: `${REFUSED} The instance must allow format=json.`,
  none: 'The agent gets no web search; community context and enrichment still work.',
};
const DEFAULT_SEARCH_MODEL = '(default)';
type ModelRow = {name: string; input: string; output: string; cache_write: string; cache_read: string};
const optional = (v: string) => v.trim() === '' ? undefined : Number(v) || 0;
const derived = (input: string, times: number) => input.trim() && Number(input) >= 0 ? `${+(Number(input) * times).toFixed(4)}` : '';

/** Settings card: gateway, token and the models with their prices. */
export function AiSettingsCard({onMessage}: {onMessage: (m: {ok: boolean; text: string}) => void}) {
  const [s, setS] = useState<AiSettings | null>(null);
  const [base, setBase] = useState('');
  const [token, setToken] = useState('');
  const [header, setHeader] = useState<string>('bearer');
  const [rows, setRows] = useState<ModelRow[]>([]);
  const [test, setTest] = useState<AiConnectionTest | {error: string} | null>(null);
  const [testing, setTesting] = useState(false);
  const [budget, setBudget] = useState('');
  const [cap, setCap] = useState('');
  const [usage, setUsage] = useState<AiMonthUsage | null>(null);
  const [search, setSearch] = useState<AiWebSearch>('gateway');
  const [searx, setSearx] = useState('');
  const [headers, setHeaders] = useState('');
  const [searchModel, setSearchModel] = useState('');
  const [query, setQuery] = useState('');
  const [searchTest, setSearchTest] = useState<AiSearchTest | {failed: string} | null>(null);
  const [searching, setSearching] = useState(false);
  const fail = (e: any) => onMessage({ok: false, text: String(e.message ?? e)});
  const load = (x: AiSettings) => { setS(x); setBase(x.base_url); setToken(''); setHeaders(''); setHeader(x.auth_header);
    setBudget(String(x.monthly_budget_usd)); setCap(String(x.token_cap_per_run));
    setSearch(x.web_search); setSearx(x.searxng_url); setSearchModel(x.search_model);
    setRows(x.models.map(m => ({name: m.name, input: String(m.input), output: String(m.output),
      cache_write: m.cache_write == null ? '' : String(m.cache_write), cache_read: m.cache_read == null ? '' : String(m.cache_read)})));
    api.aiUsage().then(setUsage).catch(() => {}); };
  useEffect(() => { api.aiSettings().then(load).catch(fail); }, []);
  if (!s) return null;
  const models: AiModel[] = rows.filter(r => r.name.trim()).map(r => ({name: r.name.trim(), input: Number(r.input) || 0,
    output: Number(r.output) || 0, cache_write: optional(r.cache_write), cache_read: optional(r.cache_read)}));
  const limits = {...(budget.trim() ? {monthly_budget_usd: Number(budget)} : {}),
    ...(cap.trim() ? {token_cap_per_run: Number(cap.replace(/[,\s]/g, ''))} : {})};
  const save = () => api.saveAiSettings({base_url: base, auth_header: header, models, ...limits, web_search: search,
    searxng_url: searx, search_model: models.some(m => m.name === searchModel) ? searchModel : '', ...(token ? {token} : {}), ...(headers.trim() ? {custom_headers: headers} : {})})
    .then(x => { load(x); onMessage({ok: true, text: 'AI settings saved'}); }).catch(fail);
  const runTest = () => { setTesting(true); setTest(null);
    api.testAi().then(setTest).catch(e => setTest({error: String(e.message ?? e)})).finally(() => setTesting(false)); };
  const runSearchTest = () => { setSearching(true); setSearchTest(null);
    api.testAiSearch(query).then(setSearchTest).catch(e => setSearchTest({failed: String(e.message ?? e)})).finally(() => setSearching(false)); };
  const searchModels = [{value: DEFAULT_SEARCH_MODEL, label: 'Same as the investigating model'},
    ...models.map(m => ({value: m.name, label: m.name}))];
  const set = (i: number, k: keyof ModelRow, v: string) => setRows(rows.map((r, j) => j === i ? {...r, [k]: v} : r));
  return (
    <Card>
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={2}>AI investigation</Heading>
        <Text color="secondary">The agent calls an Anthropic-format endpoint, such as the company AI gateway. Left empty, the tool uses
          ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN (or ANTHROPIC_API_KEY) from the environment, like Claude Code. The TLS
          verification setting below applies to these calls too. <Link href={docsHref('settings', 'ai-gateway')}>How it works</Link></Text>
        {s.claude_code_settings && <Text type="supporting" color="secondary">Claude Code settings file found
          (~/.claude/settings.json): its ANTHROPIC_* values are used for any field left empty here and not set in the
          environment.</Text>}
        {s.claude_code_tls_off && <Banner status="warning" title="Claude Code skips TLS verification here"
          description="Its settings set NODE_TLS_REJECT_UNAUTHORIZED=0, probably for the company's TLS inspection. The tool still verifies certificates: set TLS verification below to off, or better, point it to the company CA bundle." />}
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
          {s.claude_code_models.filter(m => !rows.some(r => r.name.trim() === m)).length > 0 && <Button variant="ghost" label="Add models from Claude Code"
            onClick={() => setRows([...rows, ...s.claude_code_models.filter(m => !rows.some(r => r.name.trim() === m)).map(m =>
              ({name: m, input: '', output: '', cache_write: '', cache_read: ''}))])} />}
        </HStack>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <div style={{width: 652}}>
            <TextArea label="Custom headers" value={headers} onChange={setHeaders}
              placeholder={s.custom_header_names.length
                ? `${s.custom_header_names.join(', ')} (${s.custom_headers_from_env ? 'from ANTHROPIC_CUSTOM_HEADERS' : 'saved'}); type to replace`
                : 'One "Name: Value" per line, like ANTHROPIC_CUSTOM_HEADERS'} />
          </div>
          {s.custom_header_names.length > 0 && !s.custom_headers_from_env && <Button variant="ghost" label="Remove headers"
            onClick={() => api.saveAiSettings({custom_headers: ''}).then(load).catch(fail)} />}
        </HStack>
        <Text type="supporting" color="secondary">Sent with every gateway call. Values are kept locally and never shown
          again, only the header names.</Text>
        {test && ('error' in test
          ? <Banner status="error" title="Could not test" description={test.error} />
          : <VStack gap={1}>
              <HStack><Badge variant={test.ok ? 'success' : 'error'}
                label={`${test.ok ? 'Connected' : 'Not all models answered'} · ${test.models.filter(m => m.ok).length} of ${test.models.length} models answered`} /></HStack>
              {test.models.filter(m => !m.ok).map(m => <Text key={m.name} type="supporting" color="secondary">{m.name}: {m.error}</Text>)}
            </VStack>)}
        <Text weight="semibold">Models and prices (USD per 1M tokens)</Text>
        <Text type="supporting" color="secondary">Enter the price you pay; it is only used to estimate cost. Cache writes are counted at 1.25× and cache reads at 0.1× the input price unless you enter the model's own cache prices. Test connection uses saved settings.</Text>
        <HStack gap={2}>
          <span style={{width: 260}}><Text type="supporting" weight="semibold">Model (as the gateway names it)</Text></span>
          <span style={{width: 110}}><Text type="supporting" weight="semibold">Input $</Text></span>
          <span style={{width: 110}}><Text type="supporting" weight="semibold">Output $</Text></span>
          <span style={{width: 110}}><Text type="supporting" weight="semibold">Cache write $</Text></span>
          <span style={{width: 110}}><Text type="supporting" weight="semibold">Cache read $</Text></span>
        </HStack>
        {rows.map((r, i) => (
          <HStack key={i} gap={2} vAlign="center">
            <TextInput label="Model" isLabelHidden width={260} value={r.name} onChange={v => set(i, 'name', v)} />
            <TextInput label="Input price" isLabelHidden width={110} value={r.input} onChange={v => set(i, 'input', v)} />
            <TextInput label="Output price" isLabelHidden width={110} value={r.output} onChange={v => set(i, 'output', v)} />
            <TextInput label="Cache write price" isLabelHidden width={110} value={r.cache_write} onChange={v => set(i, 'cache_write', v)}
              placeholder={derived(r.input, 1.25)} />
            <TextInput label="Cache read price" isLabelHidden width={110} value={r.cache_read} onChange={v => set(i, 'cache_read', v)}
              placeholder={derived(r.input, 0.1)} />
            <Button variant="ghost" label="Remove" onClick={() => setRows(rows.filter((_, j) => j !== i))} />
          </HStack>
        ))}
        <HStack><Button label="Add model" onClick={() => setRows([...rows, {name: '', input: '', output: '', cache_write: '', cache_read: ''}])} /></HStack>
        <HStack gap={3} vAlign="start" wrap="wrap">
          <TextInput label="Monthly budget (USD)" description="Blocks new runs." width={200} value={budget} onChange={setBudget} />
          <TextInput label="Token cap per run" description="Stops one run." width={200} value={cap} onChange={setCap} />
        </HStack>
        {usage && <SpendBar u={usage} label={`Spent in ${usage.label.split(' ')[0]}`} />}
        {usage && <UsageTable u={usage} />}
        <HStack gap={3} vAlign="end" wrap="wrap">
          <Selector label="Web search" value={search} options={SEARCH_OPTIONS} width={380}
            onChange={v => v && setSearch(v as AiWebSearch)} />
          <TextInput label="SearXNG URL" width={300} value={searx} onChange={setSearx} isDisabled={search !== 'searxng'}
            placeholder="https://searx.example" />
        </HStack>
        <Text type="supporting" color="secondary">{SEARCH_HELP[search]}</Text>
        {search === 'gateway' && <HStack gap={3} vAlign="end" wrap="wrap">
          <Selector label="Search model" value={searchModel || DEFAULT_SEARCH_MODEL} options={searchModels} width={380}
            onChange={v => setSearchModel(!v || v === DEFAULT_SEARCH_MODEL ? '' : v)} />
          <TextInput label="Test query" width={220} value={query} onChange={setQuery} placeholder="example.com malware" />
          <Button label="Test web search" isLoading={searching} isDisabled={!query.trim()} onClick={runSearchTest} />
        </HStack>}
        {search === 'gateway' && <Text type="supporting" color="secondary">The default is the run's own model. Test web
          search uses saved settings: the chosen search model, else the first model in the list.</Text>}
        {search === 'gateway' && searchTest && ('failed' in searchTest
          ? <Banner status="error" title="Could not test" description={searchTest.failed} />
          : <VStack gap={1}>
              <HStack><Badge variant={searchTest.ok ? 'success' : 'error'}
                label={searchTest.ok ? `${searchTest.count} result${searchTest.count === 1 ? '' : 's'} from ${searchTest.model}` : 'No search result'} /></HStack>
              {searchTest.error && <Text type="supporting" color="secondary">{searchTest.error}</Text>}
              {searchTest.titles.map((t, i) => <Text key={i} type="supporting" color="secondary">{t}</Text>)}
            </VStack>)}
        {usage && <ExportRuns u={usage} models={s.models.map(m => m.name)} />}
        <HStack><Button variant="primary" label="Save AI settings" onClick={save} /></HStack>
      </VStack>
    </Card>
  );
}

/** This month's runs, tokens and cost by model, to compare with the gateway's usage page. */
function UsageTable({u}: {u: AiMonthUsage}) {
  return (
    <VStack gap={1}>
      <Text weight="semibold">This month by model</Text>
      {u.by_model.length ? (
        <Table density="compact" idKey="model" data={u.by_model as any} columns={[
          {key: 'model', header: 'Model', width: proportional(1)},
          {key: 'runs', header: 'Runs', width: pixel(90), renderCell: (m: AiModelUsage) => fmt(m.runs)},
          {key: 'tokens', header: 'Tokens', width: pixel(130), renderCell: (m: AiModelUsage) => fmt(m.tokens)},
          {key: 'cost', header: 'Cost', width: pixel(110), renderCell: (m: AiModelUsage) => usd(m.cost)},
          {key: 'decisions', header: 'Accepted / edited / rejected', width: pixel(230), renderCell: (m: AiModelUsage) =>
            <span title={`${m.proposals} proposals, ${m.undecided} undecided${m.proposals ? ` · ${pct(m.accepted_rate)} accepted, ${pct(m.edited_rate)} edited, ${pct(m.rejected_rate)} rejected` : ''}`}>
              {m.accepted} / {m.edited} / {m.rejected}</span>},
        ] as any} />
      ) : <Text type="supporting" color="secondary">No run in {u.label} yet.</Text>}
    </VStack>
  );
}

const pct = (v: number | null) => v == null ? '—' : `${Math.round(v * 100)}%`;
const ALL = '__all__';

function monthOptions(current: string) {
  const [y, m] = current.split('-').map(Number);
  const out = [{value: ALL, label: 'Every month'}];
  for (let i = 0; i < 12; i++) {
    const d = new Date(y, m - 1 - i, 1);
    out.push({value: `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`,
      label: d.toLocaleString('en-GB', {month: 'long', year: 'numeric'})});
  }
  return out;
}

/** Download the runs and decisions as a pseudonymized JSON Lines file, to analyse outside the company network. */
function ExportRuns({u, models}: {u: AiMonthUsage; models: string[]}) {
  const [open, setOpen] = useState(false);
  const [month, setMonth] = useState(u.month);
  const [model, setModel] = useState(ALL);
  const names = [...new Set([...models, ...u.by_model.map(m => m.model)])];
  const download = () => {
    window.location.href = api.aiExportUrl(month === ALL ? undefined : month, model === ALL ? undefined : model);
    setOpen(false);
  };
  return (
    <>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Button label="Export runs (pseudonymized)…" onClick={() => setOpen(true)} />
        <Text type="supporting" color="secondary">Proposals, tool calls, tokens, cost and your decisions, as JSON, for analysis outside the company network.</Text>
      </HStack>
      <Dialog isOpen={open} onOpenChange={setOpen} width={520} purpose="form" padding={5}>
        <VStack gap={4}>
          <DialogHeader title="Export runs (pseudonymized)" onOpenChange={setOpen} />
          <Text color="secondary">A JSON Lines file: a summary with accept / edit / reject rates by model, then one line per run.
            User names, internal addresses and hosts, rules, sites, the tenant and your account are aliases; the
            pseudonymization secret is not in the file. <Link href={docsHref('ai-reference', 'exporting-runs-for-analysis')}>File format</Link></Text>
          <Selector label="Month" value={month} options={monthOptions(u.month)} onChange={v => v && setMonth(v)} width={260} />
          <Selector label="Model" value={model} options={[{value: ALL, label: 'Every model'}, ...names.map(n => ({value: n, label: n}))]}
            onChange={v => v && setModel(v)} width={260} />
          <HStack gap={2} hAlign="end">
            <Button variant="ghost" label="Cancel" onClick={() => setOpen(false)} />
            <Button variant="primary" label="Download" onClick={download} />
          </HStack>
        </VStack>
      </Dialog>
    </>
  );
}


/** The proposal's reasoning: a summary paragraph, then "- " key points as a list (issues #66, #71). The Astryx
 * reset removes plain <ul> markers, so the list is an Astryx List. Older runs' paragraphs show as they were. */
