import {useEffect, useMemo, useRef, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Grid} from '@astryxdesign/core/Grid';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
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
import {ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip} from 'recharts';
import {api, day, fmt, type Group, type Status, type ImportResult, type ImportRow, type Overview as OV, type Tier, type Triage as TriageData} from './api';
import {CasePanel} from './CasePanel';
import {Impact} from './Impact';
import {FollowUpBadges, LegendItem, PageHeader, STATUS_OPTIONS, ScorePill, Stat, StatusBadge, TIER, TierBadge} from './ui';

const axis = {fontSize: 12, fill: 'var(--color-text-secondary)'};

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
const OPEN_TIERS: Tier[] = ['P1', 'P2'];

function Triage({t, onOpen}: {t: TriageData; onOpen: (id: string) => void}) {
  const open = (tier: Tier) => t.open[tier].new + t.open[tier].investigating;
  return (
    <VStack gap={4}>
      <Grid columns={{minWidth: 200, max: 4, repeat: 'fit'}} gap={4}>
        {OPEN_TIERS.map(tier => (
          <Stat key={tier} label={`Open ${TIER[tier].label}`} value={fmt(open(tier))}
            hint={`${fmt(t.open[tier].new)} new, ${fmt(t.open[tier].investigating)} investigating`} />
        ))}
        <Stat label="New in the last import" value={fmt(t.new_last_import)} hint="Cases seen for the first time" />
        <Stat label="P1/P2 with a verdict" value={`${t.decided_pct}%`} hint={`of ${fmt(t.p1_p2_total)} P1/P2 cases`} />
      </Grid>
      <Card>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={4} accessibilityLevel={2}>Oldest open P1/P2 cases</Heading>
            <Text type="supporting" color="secondary">Age counts from the import that first showed the case.</Text>
          </VStack>
          <Table density="compact" idKey="id" data={t.oldest_open as any} textOverflow="truncate"
            emptyState={<EmptyState title="Nothing open" description="Every P1/P2 case has a verdict." isCompact />} columns={[
              {key: 'tier', header: 'Tier', width: pixel(70), renderCell: (r: any) => <TierBadge tier={r.tier} />},
              {key: 'id', header: 'Case', width: pixel(160), renderCell: (r: any) => <Button size="sm" variant="ghost" label={r.id} onClick={() => onOpen(r.id)} />},
              {key: 'entity', header: 'User / host', width: proportional(1)},
              {key: 'threat', header: 'Threat', width: proportional(1)},
              {key: 'status', header: 'Status', width: pixel(130), renderCell: (r: any) => <StatusBadge status={r.status} />},
              {key: 'age_days', header: 'Open for', align: 'end', width: pixel(100), renderCell: (r: any) => r.age_days == null ? '—' : r.age_days === 0 ? 'today' : `${r.age_days} d`},
            ] as any} />
        </VStack>
      </Card>
    </VStack>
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
      <PageHeader title="Overview" help="pages/overview" sub={`What needs attention in ${tenant} · logs ${day(ov.period[0])} → ${day(ov.period[1])}. Trends and customer numbers are on Insights.`}
        end={<Button variant="primary" label="Open P1 queue" onClick={() => go('queue')} />} />
      {topShare >= 20 && (
        <Banner status="warning" collapsible={false}
          title={`${top.entity} produced ${topShare.toFixed(1)}% of this tenant's logs`}
          description="A single source producing most logs is usually noise (Proxy/VPN, misconfiguration). Check its cases in the queue." />
      )}
      {triage ? <Triage t={triage} onOpen={setOpen} /> : <Spinner />}
      <Heading level={3} accessibilityLevel={2}>Impact</Heading>
      <Impact data={ov.impact} />
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={2}>Daily logs by priority</Heading>
        <Grid columns={{minWidth: 300, max: 3, repeat: 'fit'}} gap={4}>
          {(['P1', 'P2', 'P3'] as Tier[]).map(t => (
            <Card key={t}>
              <VStack gap={2}>
                <HStack hAlign="between"><LegendItem color={TIER[t].color} label={TIER[t].label} /><Text type="supporting" color="secondary">{fmt(ov.tier_logs[t])} logs</Text></HStack>
                <ResponsiveContainer width="100%" height={140}>
                  <BarChart data={ov.daily} margin={{top: 5, right: 4, left: 0, bottom: 0}}>
                    <CartesianGrid vertical={false} stroke="var(--color-border)" />
                    <XAxis dataKey="day" tick={axis} axisLine={false} tickLine={false} tickFormatter={d => d.slice(5)} minTickGap={24} />
                    <YAxis tick={axis} axisLine={false} tickLine={false} width={48} tickFormatter={fmt} />
                    <Tooltip formatter={(v: number) => [fmt(v), t]} cursor={{fill: 'var(--color-background-muted)'}} />
                    <Bar dataKey={t} fill={TIER[t].color} radius={[3, 3, 0, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </VStack>
            </Card>
          ))}
        </Grid>
        <Text type="supporting" color="secondary">Each chart has its own scale.</Text>
      </VStack>
      <Card>
        <VStack gap={3}>
          <Heading level={4} accessibilityLevel={2}>Top log sources</Heading>
          <Table density="compact" idKey="entity" data={ov.top_entities as any} columns={[
            {key: 'entity', header: 'User / host'},
            {key: 'logs', header: 'Logs', align: 'end', width: pixel(120), renderCell: (r: any) => fmt(r.logs)},
            {key: 's', header: '% tenant', align: 'end', width: pixel(100), renderCell: (r: any) => `${((100 * r.logs) / ov.logs).toFixed(1)}%`},
          ] as any} />
        </VStack>
      </Card>
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={760} padding={6}>
        {open && <CasePanel id={open} />}
      </Drawer>
    </VStack>
  );
}

export function Queue({tenant}: {tenant: string}) {
  const [tier, setTier] = useState('P1');
  const [q, setQ] = useState('');
  const [debounced, setDebounced] = useState('');
  const [status, setStatus] = useState('open');
  const [category, setCategory] = useState('');
  const [action, setAction] = useState('');
  const [groupBy, setGroupBy] = useState<'entity' | 'threat'>('entity');
  const [rev, setRev] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  useEffect(() => { const t = setTimeout(() => setDebounced(q), 250); return () => clearTimeout(t); }, [q]);
  const {data: groups, err} = useLoad<Group[]>(
    () => api.queue(tenant, tier === 'all' ? undefined : tier, debounced || undefined, status === 'all' ? undefined : status,
      {category: category.trim() || undefined, action: action.trim() || undefined, group_by: groupBy}),
    [tenant, tier, debounced, status, category, action, groupBy, rev]);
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
  return (
    <VStack gap={4}>
      <PageHeader title="Investigation queue" help="triage-rules"
        sub={byThreat ? 'Cases are grouped by threat so one verdict can cover every user it hit.' : 'Cases are grouped by user/host so each machine is handled once.'} />
      <HStack gap={3} vAlign="end" wrap="wrap">
        <SegmentedControl label="Priority" value={tier} onChange={setTier}>
          {(['P1', 'P2', 'P3'] as Tier[]).map(t => <SegmentedControlItem key={t} value={t} label={ov ? `${t} (${fmt(ov.cases[t])})` : t} />)}
          <SegmentedControlItem value="all" label="All" />
        </SegmentedControl>
        <SegmentedControl label="Group by" value={groupBy} onChange={v => setGroupBy(v as 'entity' | 'threat')}>
          <SegmentedControlItem value="entity" label="User / host" />
          <SegmentedControlItem value="threat" label="Threat" />
        </SegmentedControl>
        <Selector label="Status" isLabelHidden value={status} onChange={v => setStatus(v ?? 'open')} width={200}
          options={[{value: 'open', label: 'Open (new + investigating)'}, ...STATUS_OPTIONS, {value: 'all', label: 'All statuses'}]} />
        <TextInput label="Search" isLabelHidden startIcon="search" placeholder="User, host, threat, case ID…" value={q} onChange={setQ} width={280} hasClear />
        <TextInput label="Category" isLabelHidden placeholder="Category, e.g. dns-c2" value={category} onChange={setCategory} width={190} hasClear />
        <TextInput label="Action" isLabelHidden placeholder="Action, e.g. alert" value={action} onChange={setAction} width={160} hasClear />
      </HStack>
      {picked.size > 0 && (
        <Card padding={3}>
          <BulkStatus ids={[...picked]} label={`Set status of ${fmt(picked.size)} selected case${picked.size > 1 ? 's' : ''}`}
            onDone={() => { setPicked(new Set()); reload(); }} onClear={() => setPicked(new Set())} />
        </Card>
      )}
      {err && <Banner status="error" title="Could not load the queue" description={err} />}
      {!groups ? <Spinner /> : groups.length === 0 ? (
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
                          endContent={<HStack gap={1}><FollowUpBadges recurring={c.recurring} newSince={c.new_since_verdict} /><StatusBadge status={c.status} /><TierBadge tier={c.tier} /></HStack>} />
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
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={760} padding={6}>
        {open && <CasePanel id={open} onChanged={reload} />}
      </Drawer>
    </VStack>
  );
}

function BulkStatus({ids, label, onDone, onClear}: {ids: string[]; label: string; onDone: () => void; onClear?: () => void}) {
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
              description={`${fmt(result.duplicates)} duplicate rows skipped.${result.expired ? ` ${fmt(result.expired)} rows older than the 3-month window skipped.` : ''}${result.missing_columns.length ? ` Missing optional columns: ${result.missing_columns.join(', ')}.` : ''}`} />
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
