// AI investigation of several cases from the queue (backend/pti/ai_batch.py): the start dialog, the progress of the
// batch, and the list of proposals that wait for a decision.
import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Link} from '@astryxdesign/core/Link';
import {List, ListItem} from '@astryxdesign/core/List';
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {Dialog, DialogHeader} from '@astryxdesign/core/Dialog';
import {api, fmt, type AiBatch, type AiBatchPlan, type AiMonthUsage, type AiPending, type AiSettings, type Case, type Group} from './api';
import {Decide, price, usd} from './Ai';
import {ScorePill, StatusBadge, TierBadge} from './ui';

const cases = (n: number) => `${fmt(n)} case${n === 1 ? '' : 's'}`;
const message = (e: any) => String(e.message ?? e);

/** The cases of a list with the same reason, on one line each. */
function byReason(rows: {case_id: string; reason: string}[]): {reason: string; ids: string[]}[] {
  const out = new Map<string, string[]>();
  rows.forEach(r => out.set(r.reason, [...(out.get(r.reason) ?? []), r.case_id]));
  return [...out].map(([reason, ids]) => ({reason, ids}));
}
const names = (ids: string[]) => ids.length > 3 ? `${ids.slice(0, 3).join(', ')} and ${fmt(ids.length - 3)} more` : ids.join(', ');

/** Pick the model and see what the selection comes to, then start. */
export function BatchDialog({ids, onClose, onStarted}: {ids: string[]; onClose: () => void; onStarted: (b: AiBatch) => void}) {
  const [settings, setSettings] = useState<AiSettings | null>(null);
  const [model, setModel] = useState<string | null>(null);
  const [similar, setSimilar] = useState(false);
  const [plan, setPlan] = useState<AiBatchPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.aiSettings().then(s => { setSettings(s); setModel(s.models[0]?.name ?? null); }).catch(e => setErr(message(e)));
  }, []);
  useEffect(() => {
    if (!model) return;
    let alive = true;
    setPlan(null); setErr(null);
    api.previewAiBatch(ids, model, similar).then(p => alive && setPlan(p)).catch(e => alive && setErr(message(e)));
    return () => { alive = false; };
  }, [model, similar]);
  const n = plan?.investigate.length ?? 0;
  const start = async () => {
    if (!model) return;
    setBusy(true); setErr(null);
    try { onStarted(await api.startAiBatch(ids, model, similar)); }
    catch (e: any) { setErr(message(e)); setBusy(false); }
  };
  const left = plan?.budget_left ?? 0;
  const tight = !!plan?.estimate && plan.estimate.cost > left;
  return (
    <Dialog isOpen onOpenChange={o => !o && onClose()} width={560} purpose="form" padding={5}>
      <VStack gap={4}>
        <DialogHeader title={plan ? `Investigate ${cases(n)} with AI` : 'Investigate with AI'} onOpenChange={o => !o && onClose()}
          subtitle="The agent proposes a verdict for each case. You decide on every one." />
        {settings && !settings.models.length
          ? <Text color="secondary">Add the gateway's models and their prices under AI investigation in <Link href="#settings">Settings</Link>.</Text>
          : <Selector label="Model" value={model} onChange={setModel}
              options={(settings?.models ?? []).map(m => ({value: m.name, label: `${m.name} · ${price(m)}`}))} />}
        {model && !plan && !err && <Spinner />}
        {plan && <>
          <List hasDividers density="compact">
            <ListItem label={`${cases(n)} to investigate`} description={n > plan.at_once ? `${plan.at_once} at a time, the others wait in line` : undefined} />
            {(plan.similar.length > 0 || similar) && <ListItem
              label={similar ? 'Near-identical cases included' : `${fmt(plan.similar.length)} near-identical case${plan.similar.length === 1 ? '' : 's'} left out`}
              description={similar ? 'Each gets its own run' : 'Each shares two or more signals with a case that is investigated'}
              endContent={<Button size="sm" variant="ghost" label={similar ? 'Leave them out' : 'Include them'} onClick={() => setSimilar(!similar)} />} />}
            {byReason(plan.left_out).map(r => <ListItem key={r.reason} label={`${cases(r.ids.length)} left out`} description={`${r.reason} ${names(r.ids)}`} />)}
          </List>
          <VStack gap={1}>
            <HStack hAlign="between" gap={2}>
              <Text weight="semibold">{plan.estimate ? `About ${usd(plan.estimate.cost)}` : 'Cost not known yet'}</Text>
              <Text color="secondary">{usd(left)} left this month</Text>
            </HStack>
            <Text type="supporting" color="secondary">{plan.estimate
              ? `From the average cost of ${fmt(plan.estimate.runs)} earlier run${plan.estimate.runs === 1 ? '' : 's'} on this model.`
              : 'This model has no earlier run to estimate from. Try it on a few cases first.'}</Text>
          </VStack>
          {tight && <Banner status="warning" collapsible={false} title="The budget may run out on the way"
            description="Cases that still wait when it is used up are not started; the queue names them." />}
        </>}
        {err && <Banner status="error" collapsible={false} title="AI investigation" description={err} />}
        <HStack gap={2} hAlign="end">
          <Button variant="ghost" label="Cancel" onClick={onClose} />
          <Button variant="primary" label={plan ? `Investigate ${cases(n)}` : 'Investigate'} isDisabled={!n} isLoading={busy} onClick={start} />
        </HStack>
      </VStack>
    </Dialog>
  );
}

/** How far the batch is, then, once it ended, the cases without a proposal and why. */
export function BatchProgress({batch: b, onChange, onDismiss}: {batch: AiBatch; onChange: (b: AiBatch) => void; onDismiss: () => void}) {
  const [usage, setUsage] = useState<AiMonthUsage | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const ended = b.total - b.running - b.waiting;
  useEffect(() => { api.aiUsage().then(setUsage).catch(() => {}); }, [ended, b.id]);
  const title = `${fmt(b.done)} of ${cases(b.total)} investigated`;
  const state = [b.running && `${fmt(b.running)} running`, b.waiting && `${fmt(b.waiting)} waiting`,
    b.failed && `${fmt(b.failed)} without a proposal`, b.skipped && `${fmt(b.skipped)} not started`].filter(Boolean).join(', ');
  return (
    <Card padding={4}>
      <VStack gap={2}>
        <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
          <HStack gap={2} vAlign="center">
            {b.active && <Spinner size="sm" />}
            <Text weight="semibold">{title}</Text>
            <Text color="secondary">{state}</Text>
          </HStack>
          <HStack gap={3} vAlign="center">
            <Text color="secondary">{usd(b.cost)}{b.active ? ' so far' : ''}{usage && ` · ${usd(usage.spent_usd)} of ${usd(usage.budget_usd)} this month`}</Text>
            {b.waiting > 0 && <Button size="sm" variant="ghost" label="Cancel the waiting cases"
              onClick={() => api.cancelAiBatch(b.id).then(onChange).catch(e => setErr(message(e)))} />}
            {!b.active && <Button size="sm" variant="ghost" label="Dismiss" onClick={onDismiss} />}
          </HStack>
        </HStack>
        {b.active && <ProgressBar label={title} isLabelHidden value={ended} max={b.total} />}
        {byReason(b.problems).map(r => <Text key={r.reason} type="supporting" color="secondary">{names(r.ids)}: {r.reason}</Text>)}
        {err && <Text type="supporting" color="secondary">{err}</Text>}
      </VStack>
    </Card>
  );
}

/** The queue's cases with a proposal that waits: each with its summary and the decision; the harmless ones can be ticked
 * and accepted together. */
export function Proposals({groups, pending, onOpen, onDecided}: {groups: Group[]; pending: AiPending[]; onOpen: (id: string, run: number) => void;
  onDecided: () => void}) {
  const [picked, setPicked] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ok: boolean; text: string} | null>(null);
  const byId = new Map(groups.flatMap(g => g.cases).map(c => [c.id, c]));
  const rows = pending.flatMap(p => byId.has(p.case_id) ? [{p, c: byId.get(p.case_id) as Case}] : []);
  rows.sort((a, b) => Number(b.p.accept_together) - Number(a.p.accept_together) || b.c.score - a.c.score);
  const easy = rows.filter(r => r.p.accept_together).map(r => r.p.id);
  const ticked = picked.filter(id => easy.includes(id));  // only what the analyst can see is accepted
  const accept = async () => {
    setBusy(true); setNote(null);
    try {
      const r = await api.acceptAiProposals(ticked);
      setNote(r.skipped.length ? {ok: false, text: byReason(r.skipped.map(s => ({case_id: s.case_id ?? `run ${s.run}`, reason: s.reason})))
        .map(x => `${names(x.ids)}: ${x.reason}`).join(' ')} : {ok: true, text: `${cases(r.accepted.length)} closed.`});
      setPicked([]); onDecided();
    } catch (e: any) { setNote({ok: false, text: message(e)}); }
    finally { setBusy(false); }
  };
  return (
    <VStack gap={3}>
      {note && <Banner status={note.ok ? 'success' : 'warning'} title={note.ok ? note.text : 'Some proposals were not accepted'} description={note.ok ? undefined : note.text} />}
      {rows.length === 0 ? (
        <EmptyState title="No proposal to review" description={pending.length ? 'The filters hide the cases with a proposal.'
          : 'Tick cases in the queue and choose Investigate with AI.'} />
      ) : <>
        <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
          <Text color="secondary">{cases(rows.length)} with a proposal to review</Text>
          {easy.length > 0 && <HStack gap={2} vAlign="center">
            <Button size="sm" variant="ghost" label={ticked.length === easy.length ? 'Untick all' : `Tick all benign and false positive (${fmt(easy.length)})`}
              onClick={() => setPicked(ticked.length === easy.length ? [] : easy)} />
            <Button size="sm" variant="primary" label={`Accept ${fmt(ticked.length)} ticked`} isDisabled={!ticked.length} isLoading={busy} onClick={accept} />
          </HStack>}
        </HStack>
        <VStack gap={2}>
          {rows.map(({p, c}) => (
            <Card key={p.id} padding={4}>
              <HStack gap={3} vAlign="start">
                <div style={{width: 24, flexShrink: 0, paddingTop: 2}}>
                  {p.accept_together && <CheckboxInput label={`Select ${c.id}`} isLabelHidden value={ticked.includes(p.id)}
                    onChange={v => setPicked(v ? [...ticked, p.id] : ticked.filter(i => i !== p.id))} />}
                </div>
                <div style={{flex: 1, minWidth: 0}}>
                  <VStack gap={3}>
                    <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
                      <HStack gap={3} vAlign="center">
                        <ScorePill score={c.score} />
                        <VStack gap={0}>
                          <Text weight="semibold">{c.threat}</Text>
                          <Text type="supporting" color="secondary">{c.entity} · {c.id}</Text>
                        </VStack>
                      </HStack>
                      <HStack gap={2} vAlign="center">
                        <Text type="supporting" color="secondary">AI proposes</Text>
                        <StatusBadge status={p.proposal.verdict} /><TierBadge tier={c.tier} />
                      </HStack>
                    </HStack>
                    <Text>{summary(p.proposal.reasoning)}</Text>
                    <Decide run={p} p={p.proposal} onDecided={onDecided} brief
                      more={<Button size="sm" variant="ghost" label="Full proposal" onClick={() => onOpen(c.id, p.id)} />} />
                  </VStack>
                </div>
              </HStack>
            </Card>
          ))}
        </VStack>
      </>}
    </VStack>
  );
}

/** The summary paragraph of a reasoning, without its bullets. */
const summary = (text: string) => text.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('- ')).join(' ') || text;
