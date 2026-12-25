import type React from 'react';
import {useEffect, useMemo, useRef, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
import {Badge} from '@astryxdesign/core/Badge';
import {Button} from '@astryxdesign/core/Button';
import {Drawer} from '@astryxdesign/core/Drawer';
import {Collapsible} from '@astryxdesign/core/Collapsible';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {List, ListItem} from '@astryxdesign/core/List';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {api, day, fmt, type AiBatch, type AiPending, type Group, type Lookalike, type Status, type ImportResult, type ImportRow, type Overview as OV, type Tier, type Triage as TriageData} from './api';
import {BatchDialog, BatchProgress, Proposals} from './AiBatch';
import {CasePanel, lookalikeNote} from './CasePanel';
import {OverviewHead} from './OverviewHead';
import {FollowUpBadges, PageHeader, STATUS, STATUS_OPTIONS, ScorePill, StatusBadge, TierBadge} from './ui';

function useLoad<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    setErr(null);
    fn().then(d => alive && setData(d)).catch(e => alive && setErr(String(e.message ?? e)));
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return {data, err};
}

/* ================= OVERVIEW (analyst: what needs doing now) ================= */
function OldestOpen({t, onOpen, go}: {t: TriageData; onOpen: (id: string) => void; go: (p: string) => void}) {
  return (
    <Card>
      <VStack gap={3}>
        <HStack hAlign="between" vAlign="start" gap={3} wrap="wrap">
          <VStack gap={1}>
            <Heading level={4} accessibilityLevel={2}>Oldest open P1/P2 cases</Heading>
            <Text type="supporting" color="secondary">
              {`${fmt(t.oldest_open.length)} of ${fmt(t.open_p1_p2)}, P1 first, then by age and score.`}
            </Text>
          </VStack>
          <Button label="See all cases in the queue" onClick={() => go('queue')} />
        </HStack>
        <Table density="compact" idKey="id" data={t.oldest_open as any} textOverflow="truncate"
          emptyState={<EmptyState title="Nothing open" description="Every P1/P2 case has a verdict." isCompact />} columns={[
            {key: 'tier', header: 'Tier', width: pixel(70), renderCell: (r: any) => <TierBadge tier={r.tier} />},
            {key: 'id', header: 'Case', width: pixel(160), renderCell: (r: any) => <Button size="sm" variant="ghost" label={r.id} onClick={() => onOpen(r.id)} />},
            {key: 'entity', header: 'User / host', width: proportional(1)},
            {key: 'threat', header: 'Threat', width: proportional(1)},
            {key: 'status', header: 'Status', width: pixel(130), renderCell: (r: any) => <StatusBadge status={r.status} />},
            {key: 'score', header: 'Score', width: pixel(80), renderCell: (r: any) => <ScorePill score={r.score} />},
            {key: 'age_days', header: 'Open for', align: 'end', width: pixel(100), renderCell: (r: any) => r.age_days == null ? '—' : r.age_days === 0 ? 'today' : `${r.age_days} d`},
          ] as any} />
      </VStack>
    </Card>
  );
}

export function Overview({tenant, go}: {tenant: string; go: (p: string) => void}) {
  const {data: ov, err} = useLoad<OV>(() => api.overview(tenant), [tenant]);
  const {data: triage} = useLoad<TriageData>(() => api.triage(tenant), [tenant]);
  const [open, setOpen] = useState<string | null>(null);
  if (err) return <Banner status="error" title="Could not load the overview" description={err} />;
  if (!ov) return <Spinner />;
  const top = ov.top_entities[0];
  const topShare = top && ov.logs ? (100 * top.logs) / ov.logs : 0;
  return (
    <VStack gap={6}>
      <PageHeader title="Overview" help="overview/overview" sub={`What needs attention in ${tenant} · logs ${day(ov.period[0])} → ${day(ov.period[1])}. How the months compare is on Insights.`}
        end={<Button variant="primary" label="Open P1 queue" onClick={() => go('queue')} />} />
      {topShare >= 20 && (
        <Banner status="warning" collapsible={false}
          title={`${top.entity} produced ${topShare.toFixed(1)}% of this tenant's logs`}
          description="A single source producing most logs is usually noise (Proxy/VPN, misconfiguration). Check its cases in the queue." />
      )}
      {triage ? <OverviewHead t={triage} impact={ov.impact} /> : <Spinner />}
      {triage && <OldestOpen t={triage} onOpen={setOpen} go={go} />}
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={900} padding={6}>
        {open && <CasePanel id={open} />}
      </Drawer>
    </VStack>
  );
}

/** Open cases that share two or more signals with a case closed as false positive or benign: show only them, then
 * close them all with the verdict and note of the case each one looks like. */
function LookalikesBanner({likes, visible, only, onShow, onDone}: {likes: {case_id: string; like: Lookalike}[];
  visible: Set<string>; only: boolean; onShow: (on: boolean) => void; onDone: () => void}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const n = likes.length;
  const shown = likes.filter(l => visible.has(l.case_id));  // only what the analyst can see is closed
  const closeAll = async () => {
    setBusy(true); setErr(null);
    const byLike = new Map<string, {like: Lookalike; ids: string[]}>();
    shown.forEach(({case_id, like}) => {
      const g = byLike.get(like.id) ?? {like, ids: []};
      g.ids.push(case_id); byLike.set(like.id, g);
    });
    try {
      for (const {like, ids} of byLike.values()) await api.bulkStatus(ids, like.status, lookalikeNote(like));
      onShow(false); onDone();
    } catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <Banner status="info" collapsible={false}
      title={`${fmt(n)} open case${n > 1 ? 's look' : ' looks'} like cases you closed as false positive or benign`}
      description={<>Each shares two or more signals (threat, IP, domain, hash) with a closed case. Check them, then close
        them with the same verdict and note.{err && <> Could not update the cases: {err}</>}</>}
      endContent={<HStack gap={1}>
        <Button variant="ghost" size="sm" label={only ? 'Show all cases' : 'Show only these'} onClick={() => onShow(!only)} />
        {only && shown.length > 0 &&
          <Button size="sm" label={`Close ${fmt(shown.length)} with the same verdict`} isLoading={busy} onClick={closeAll} />}
      </HStack>} />
  );
}

/** `find` opens the queue on every case that matches a text, whatever its tier and status. */
export function Queue({tenant, find = ''}: {tenant: string; find?: string}) {
  const [tier, setTier] = useState(find ? 'all' : 'P1');
  const [q, setQ] = useState(find);
  const [debounced, setDebounced] = useState(find);
  const [status, setStatus] = useState(find ? 'all' : 'open');
  const [category, setCategory] = useState('');
  const [action, setAction] = useState('');
  const [groupBy, setGroupBy] = useState<'entity' | 'threat'>('entity');
  const [onlyLike, setOnlyLike] = useState<Lookalike['kind'] | null>(null);
  const [rev, setRev] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [openRun, setOpenRun] = useState<number | undefined>();
  const [aiOnly, setAiOnly] = useState(false);  // the cases with an AI proposal to decide on
  const [asking, setAsking] = useState(false);
  const [batch, setBatch] = useState<AiBatch | null>(null);
  const [pending, setPending] = useState<AiPending[]>([]);
  const [dismissed, setDismissed] = useState(Number(localStorage.getItem(`pti.ai-batch-seen.${tenant}`)) || 0);
  useEffect(() => { const t = setTimeout(() => setDebounced(q), 250); return () => clearTimeout(t); }, [q]);
  const {data: groups, err} = useLoad<Group[]>(
    () => api.queue(tenant, tier === 'all' ? undefined : tier, debounced || undefined, status === 'all' ? undefined : status,
      {category: category.trim() || undefined, action: action.trim() || undefined, group_by: groupBy,
        lookalike: onlyLike ?? undefined, ai_proposal: aiOnly ? 'true' : undefined}),
    [tenant, tier, debounced, status, category, action, groupBy, onlyLike, aiOnly, rev]);
  const {data: likes} = useLoad(() => api.lookalikes(tenant), [tenant, rev]);
  const threatLikes = likes?.filter(l => l.like.kind === 'threat') ?? [];
  const closeLikes = likes?.filter(l => l.like.kind === 'not_a_threat') ?? [];
  const showLikes = (kind: Lookalike['kind']) => (on: boolean) => {
    setOnlyLike(on ? kind : null);
    if (on) { setTier('all'); setStatus('open'); }
  };
  const {data: ov} = useLoad<OV>(() => api.overview(tenant), [tenant, rev]);
  // Keep only selections that are still visible after a reload or filter change.
  useEffect(() => {
    if (!groups) return;
    const visible = new Set(groups.flatMap(g => g.cases.map(c => c.id)));
    setPicked(p => { const n = new Set([...p].filter(id => visible.has(id))); return n.size === p.size ? p : n; });
  }, [groups]);
  const toggle = (ids: string[], on: boolean) => setPicked(p => {
    const n = new Set(p);
    ids.forEach(id => on ? n.add(id) : n.delete(id));
    return n;
  });
  const byThreat = groupBy === 'threat';
  const reload = () => setRev(r => r + 1);
  // the batch, polled while it goes on; a run that ended may have brought a proposal
  useEffect(() => { api.aiBatch(tenant).then(setBatch).catch(() => {}); }, [tenant, rev]);
  useEffect(() => {
    if (!batch?.active) return;
    const t = setTimeout(() => { api.aiBatch(tenant).then(setBatch).catch(() => setBatch({...batch})); }, 2000);
    return () => clearTimeout(t);
  }, [batch]);
  const investigated = batch ? `${batch.id}:${batch.done}` : '';
  useEffect(() => { if (aiOnly && investigated) reload(); }, [investigated]);
  useEffect(() => { api.aiProposals(tenant).then(setPending).catch(() => {}); }, [tenant, rev, investigated]);
  const showProposals = (on: boolean) => {
    setAiOnly(on);
    if (on) { setTier('all'); setStatus('open'); setOnlyLike(null); }
  };
  const closeCase = () => { setOpen(null); setOpenRun(undefined); reload(); };  // a run started inside may have ended with a proposal
  const dismiss = (id: number) => { localStorage.setItem(`pti.ai-batch-seen.${tenant}`, String(id)); setDismissed(id); };
  return (
    <VStack gap={4}>
      <PageHeader title="Investigation queue" help="overview/case-queue"
        sub={aiOnly ? 'Proposals of the AI that wait for your decision. Nothing changes on a case until you accept.' : byThreat ? 'Cases are grouped by threat so one verdict can cover every user it hit.' : 'Cases are grouped by user/host so each machine is handled once.'} />
      <HStack gap={3} vAlign="end" wrap="wrap">
        <SegmentedControl label="Priority" value={tier} onChange={setTier}>
          {(['P1', 'P2', 'P3'] as Tier[]).map(t => <SegmentedControlItem key={t} value={t} label={ov ? `${t} (${fmt(ov.cases[t])})` : t} />)}
          <SegmentedControlItem value="all" label={ov ? `All (${fmt(ov.cases.P1 + ov.cases.P2 + ov.cases.P3)})` : 'All'} />
        </SegmentedControl>
        {!aiOnly && <SegmentedControl label="Group by" value={groupBy} onChange={v => setGroupBy(v as 'entity' | 'threat')}>
          <SegmentedControlItem value="entity" label="User / host" />
          <SegmentedControlItem value="threat" label="Threat" />
        </SegmentedControl>}
        <SegmentedControl label="AI" value={aiOnly ? 'proposals' : 'all'} onChange={v => showProposals(v === 'proposals')}>
          <SegmentedControlItem value="all" label="All cases" />
          <SegmentedControlItem value="proposals" label={`AI proposals (${fmt(pending.length)})`} />
        </SegmentedControl>
        <Selector label="Status" isLabelHidden value={status} onChange={v => setStatus(v ?? 'open')} width={200}
          options={[{value: 'open', label: 'Open (new + investigating)'}, ...STATUS_OPTIONS, {value: 'all', label: 'All statuses'}]} />
        <TextInput label="Search" isLabelHidden startIcon="search" placeholder="User, host, threat, case ID…" value={q} onChange={setQ} width={280} hasClear />
        <TextInput label="Category" isLabelHidden placeholder="Category, e.g. dns-c2" value={category} onChange={setCategory} width={190} hasClear />
        <TextInput label="Action" isLabelHidden placeholder="Action, e.g. alert" value={action} onChange={setAction} width={160} hasClear />
      </HStack>
      {batch && (batch.active || (batch.problems.length > 0 && batch.id > dismissed)) &&
        <BatchProgress batch={batch} onChange={setBatch} onDismiss={() => dismiss(batch.id)} />}
      {!aiOnly && threatLikes.length > 0 && (
        <Banner status="error" collapsible={false}
          title={threatLikes.length > 1 ? `${fmt(threatLikes.length)} open cases look like confirmed threats`
            : '1 open case looks like a confirmed threat'}
          description="Each shares two or more signals with a case resolved as a true positive, so it may be the same
            threat on another user or host. They are raised to P1, except traffic from the internet that was always blocked: check
            the P1 ones first."
          endContent={<Button variant="ghost" size="sm" label={onlyLike === 'threat' ? 'Show all cases' : 'Show only these'}
            onClick={() => showLikes('threat')(onlyLike !== 'threat')} />} />
      )}
      {!aiOnly && closeLikes.length > 0 && (
        <LookalikesBanner likes={closeLikes} only={onlyLike === 'not_a_threat'} onShow={showLikes('not_a_threat')} onDone={reload}
          visible={new Set(groups?.flatMap(g => g.cases.map(c => c.id)) ?? [])} />
      )}
      {!aiOnly && picked.size > 0 && (
        <Card padding={3}>
          <BulkStatus ids={[...picked]} label={`Set status of ${fmt(picked.size)} selected case${picked.size > 1 ? 's' : ''}`}
            onDone={() => { setPicked(new Set()); reload(); }} onClear={() => setPicked(new Set())}
            more={<Button variant="secondary" label="Investigate with AI…" onClick={() => setAsking(true)} />} />
        </Card>
      )}
      {err && <Banner status="error" title="Could not load the queue" description={err} />}
      {asking && <BatchDialog ids={[...picked]} onClose={() => setAsking(false)}
        onStarted={b => { setAsking(false); setPicked(new Set()); setBatch(b); }} />}
      {!groups ? <Spinner /> : aiOnly ? (
        <Proposals groups={groups} pending={pending} onOpen={(id, run) => { setOpenRun(run); setOpen(id); }} onDecided={reload} />
      ) : groups.length === 0 ? (
        <EmptyState title="No cases" description="Try another priority, status or search term." />
      ) : (
        <>
          <Text type="supporting" color="secondary">{fmt(groups.length)} {byThreat ? 'threat' : 'user/host'} · tick cases to change several at once</Text>
          <VStack gap={2}>
            {groups.map(g => {
              const ids = g.cases.map(c => c.id);
              const all = ids.every(id => picked.has(id));
              return (
                <Card key={g.entity} padding={3}>
                  <HStack gap={3} vAlign="start">
                  <div style={{paddingTop: 8}}>
                    <CheckboxInput label={`Select all cases of ${g.entity}`} isLabelHidden value={all} onChange={v => toggle(ids, v)} />
                  </div>
                  <div style={{flex: 1, minWidth: 0}}>
                  <Collapsible defaultIsOpen={false} trigger={
                    <HStack gap={3} vAlign="center" hAlign="between" width="100%">
                      <HStack gap={3} vAlign="center">
                        <ScorePill score={g.max_score} />
                        <VStack gap={0}>
                          <Text weight="semibold">{g.entity}</Text>
                          <Text type="supporting" color="secondary">
                            {g.cases.length} case · {fmt(g.log_count)} log · {byThreat ? `${new Set(g.cases.map(c => c.entity)).size} user/host` : g.categories.slice(0, 4).join(', ')}
                          </Text>
                        </VStack>
                      </HStack>
                      <HStack gap={1}>{g.tiers.map(t => <TierBadge key={t} tier={t} />)}</HStack>
                    </HStack>}>
                    <List hasDividers density="compact">
                      {g.cases.map(c => (
                        <ListItem key={c.id} label={byThreat ? c.entity : c.threat}
                          description={`${c.id} · ${fmt(c.log_count)} log · ${c.actions.join(', ')} · ${day(c.first_ts)} → ${day(c.last_ts)}`}
                          startContent={<HStack gap={2} vAlign="center">
                            <span onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()}>
                              <CheckboxInput label={`Select ${c.id}`} isLabelHidden value={picked.has(c.id)} onChange={v => toggle([c.id], v)} />
                            </span>
                            <ScorePill score={c.score} />
                          </HStack>}
                          onClick={() => setOpen(c.id)}
                          endContent={<HStack gap={1}>{c.lookalike && (c.lookalike.kind === 'threat'
                            ? <Badge variant="error" label={`Like confirmed threat ${c.lookalike.id}`} />
                            : <Badge variant="teal" label={`Like ${c.lookalike.id} · ${STATUS[c.lookalike.status].label}`} />)}<FollowUpBadges recurring={c.recurring} newSince={c.new_since_verdict} /><StatusBadge status={c.status} /><TierBadge tier={c.tier} /></HStack>} />
                      ))}
                    </List>
                    <BulkStatus ids={ids} label="Set status of the cases listed above" onDone={reload} />
                  </Collapsible>
                  </div>
                  </HStack>
                </Card>
              );
            })}
          </VStack>
        </>
      )}
      <Drawer isOpen={!!open} onOpenChange={o => !o && closeCase()} label="Case details" width={900} padding={6}>
        {open && <CasePanel id={open} onChanged={reload} run={openRun} />}
      </Drawer>
    </VStack>
  );
}

function BulkStatus({ids, label, onDone, onClear, more}: {ids: string[]; label: string; onDone: () => void; onClear?: () => void;
  more?: React.ReactNode}) {
  const [status, setStatus] = useState<Status>('investigating');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const apply = async () => {
    setBusy(true); setErr(null);
    try { await api.bulkStatus(ids, status, note.trim() || null); setNote(''); onDone(); }
    catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <VStack gap={2}>
      <HStack gap={2} vAlign="end" wrap="wrap">
        <Selector label={label} value={status} options={STATUS_OPTIONS} onChange={v => v && setStatus(v as Status)} width={260} />
        <TextInput label="Note" value={note} onChange={setNote} placeholder="Optional" width={280} />
        <Button label={`Apply to ${ids.length} case${ids.length > 1 ? 's' : ''}`} isLoading={busy} onClick={apply} />
        {more}
        {onClear && <Button label="Clear selection" variant="secondary" onClick={onClear} />}
      </HStack>
      {err && <Banner status="error" title="Could not update the cases" description={err} />}
    </VStack>
  );
}

/* ================= IMPORT ================= */
const OTHER = 'Other name…';

export function Imports({onImported}: {onImported: (tenant: string) => void}) {
  const [choice, setChoice] = useState<string | null>(null);
  const [otherName, setOtherName] = useState('');
  const tenant = choice === OTHER ? otherName : choice ?? '';
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const {data: rows} = useLoad<ImportRow[]>(() => api.imports(), [rev]);
  const {data: saved} = useLoad<string[]>(() => api.savedTenants(), [rev]);
  useEffect(() => {
    if (!saved || choice !== null) return;
    const last = rows?.[0]?.tenant;  // newest import first
    setChoice(last && saved.includes(last) ? last : saved[0] ?? OTHER);
  }, [saved, rows]);
  const pick = async (f: File | undefined) => {
    if (!f || !tenant.trim()) return;
    setBusy(true); setErr(null); setResult(null);
    try {
      const r = await api.upload(tenant.trim(), f);
      setResult(r); setChoice(r.tenant); setOtherName(''); setRev(x => x + 1); onImported(r.tenant);
    } catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); if (input.current) input.current.value = ''; }
  };
  const cols = useMemo(() => [
    {key: 'tenant', header: 'Tenant', width: pixel(110)},
    {key: 'filename', header: 'File', width: proportional(1)},
    {key: 'period', header: 'Log period', width: pixel(280), renderCell: (r: ImportRow) => `${day(r.first_ts)} → ${day(r.last_ts)}`},
    {key: 'rows', header: 'New rows', align: 'end', width: pixel(110), renderCell: (r: ImportRow) => fmt(r.rows ?? 0)},
    {key: 'duplicates', header: 'Duplicates', align: 'end', width: pixel(90), renderCell: (r: ImportRow) => fmt(r.duplicates ?? 0)},
    {key: 'expired', header: 'Too old', align: 'end', width: pixel(90), renderCell: (r: ImportRow) => fmt(r.expired ?? 0)},
    {key: 'imported_at', header: 'Imported at', width: pixel(170), renderCell: (r: ImportRow) => day(r.imported_at)},
  ], []);
  return (
    <VStack gap={5}>
      <PageHeader title="Import logs" help="workflow/1-export-and-import" sub="CSV or XLSX export from Strata Logging Service. Data stays on this machine." />
      <Card>
        <VStack gap={4}>
          <HStack gap={3} vAlign="end" wrap="wrap">
            <Selector label="Tenant" value={choice} onChange={setChoice} options={[...(saved ?? []), OTHER]} width={220} />
            {choice === OTHER && (
              <TextInput label="New tenant name" value={otherName} onChange={setOtherName} placeholder="Saved for next imports" width={240} />
            )}
            <Button variant="primary" label={busy ? 'Importing…' : 'Choose file and import'} isLoading={busy} isDisabled={!tenant.trim()} onClick={() => input.current?.click()} />
            <input ref={input} type="file" accept=".csv,.xlsx" hidden onChange={e => pick(e.target.files?.[0])} />
          </HStack>
          {busy && <VStack gap={1}><ProgressBar label="Importing" isIndeterminate /><Text type="supporting" color="secondary">Large XLSX files can take a minute or more.</Text></VStack>}
          {err && <Banner status="error" title="Import failed" description={err} />}
          {result && (
            <Banner status="success" collapsible={false} title={`Imported ${fmt(result.rows)} logs into ${result.tenant}`}
              description={`${fmt(result.duplicates)} duplicate rows skipped.${result.expired ? ` ${fmt(result.expired)} rows older than the logs kept for this tenant skipped (Settings → Raw log retention).` : ''}${result.missing_columns.length ? ` Missing optional columns: ${result.missing_columns.join(', ')}.` : ''}`} />
          )}
        </VStack>
      </Card>
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={2}>Import history</Heading>
        <Table data={(rows ?? []) as any} columns={cols as any} idKey="id" density="compact"
          emptyState={<EmptyState title="No imports yet" isCompact />} />
      </VStack>
    </VStack>
  );
}
