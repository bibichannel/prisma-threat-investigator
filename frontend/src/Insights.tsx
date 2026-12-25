import {useEffect, useState} from 'react';
import type React from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Grid} from '@astryxdesign/core/Grid';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Drawer} from '@astryxdesign/core/Drawer';
import {Link} from '@astryxdesign/core/Link';
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Token} from '@astryxdesign/core/Token';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {api, fmt, type Fix, type Gap, type LocationRow, type Measure, type MonthState, type MonthView, type PlaceRow, type Reduction, type Tracked} from './api';
import {CasePanel} from './CasePanel';
import {PageHeader} from './ui';

const GAP_BADGE: Record<Gap['severity'], 'error' | 'warning' | 'neutral'> = {High: 'error', Medium: 'warning', Low: 'neutral'};
const ALL = '__all__';
const RANGES = [3, 6, 12].map(n => ({value: String(n), label: `Last ${n} months`}));
const PER_GROUP = 2;  // rows per kind and status while every kind is shown

function monthRange(m: string): [string, string] {
  const [y, mo] = m.split('-').map(Number);
  const last = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  return [`${m}-01`, `${m}-${String(last).padStart(2, '0')}`];
}

const name = (m: string, month: 'short' | 'long' = 'short') =>
  new Date(`${m}-01T00:00:00Z`).toLocaleString('en-US', {month, timeZone: 'UTC'});
const signed = (n: number) => n === 0 ? 'Same' : `${n > 0 ? '+' : '−'}${fmt(Math.abs(n))}`;
const queueLink = (q: string) => `#queue/${encodeURIComponent(q)}`;
const countries = new Intl.DisplayNames(['en'], {type: 'region'});

/** The chosen month against the months before it: what changed, what gets through and which fix stops it. */
export function Insights({tenant}: {tenant: string}) {
  const [months, setMonths] = useState<string[] | null>(null);
  const [month, setMonth] = useState<string | null>(null);
  const [range, setRange] = useState('6');
  const [location, setLocation] = useState<string>(ALL);
  const [sites, setSites] = useState<LocationRow[]>([]);
  const [view, setView] = useState<MonthView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [gap, setGap] = useState<Fix | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const fail = (e: any) => setErr(String(e.message ?? e));
  useEffect(() => {
    api.overview(tenant).then(o => {
      const ms = o.months.map(m => m.month).reverse();
      setMonths(ms); setMonth(ms[0] ?? null);
    }).catch(fail);
  }, [tenant]);
  useEffect(() => {
    if (!month) return;
    let alive = true;
    api.locations(tenant, ...monthRange(month)).then(s => alive && setSites(s)).catch(fail);
    return () => { alive = false; };
  }, [tenant, month]);
  useEffect(() => {
    if (!month) return;
    let alive = true;  // a slower answer for an earlier choice must not overwrite the current one
    setView(null);
    api.months(tenant, month, Number(range), location === ALL ? undefined : location)
      .then(v => alive && setView(v)).catch(e => alive && fail(e));
    return () => { alive = false; };
  }, [tenant, month, range, location]);

  if (err) return <Banner status="error" title="Could not load insights" description={err} />;
  if (!months) return <Spinner />;
  if (!months.length || !month) return <EmptyState title="No logs for this tenant yet" />;
  const names = new Set([...(location === ALL ? [] : [location]), ...sites.map(s => s.location)]);
  return (
    <VStack gap={5}>
      <PageHeader title="Insights" help="pages/insights" sub={view ? describe(view) : `${name(month, 'long')} against the months before it.`}
        end={<HStack gap={2} wrap="wrap">
          <Selector label="Months to compare" isLabelHidden value={range} onChange={v => setRange(v ?? '6')} options={RANGES} width={160} />
          <Selector label="Prisma Access location" isLabelHidden value={location} onChange={v => setLocation(v ?? ALL)} width={200}
            options={[{value: ALL, label: 'All locations'}, ...[...names].map(l => ({value: l, label: l}))]} />
          <Selector label="Month" isLabelHidden value={month} onChange={setMonth} options={months} width={130} />
        </HStack>} />
      {!view ? <Spinner /> : (
        <>
          <Grid columns={{minWidth: 230, max: 4, repeat: 'fit'}} gap={4}>
            {view.measures.map(m => <MeasureCard key={m.id} m={m} months={view.months} />)}
          </Grid>
          <Track view={view} />
          <Fixes fixes={view.fixes} month={month} onOpen={setGap} />
          <Grid columns={{minWidth: 380, max: 2, repeat: 'fit'}} gap={4}>
            <Places title="Locations" sub="Threats let through per Prisma Access location. Pick one to see only that site." head="Location" unit="Let through"
              rows={view.locations} previous={previous(view)} cell={r => <Button size="sm" variant="ghost" label={r.name} onClick={() => setLocation(r.name)} />} />
            <Places title="Attacks from the internet" sub="Source country: a hint, not proof of who is behind an attack." head="Country" unit="Events"
              rows={view.countries} previous={previous(view)} cell={r => <Text>{countries.of(r.name) ?? r.name}</Text>} />
          </Grid>
          <Text type="supporting" color="secondary">
            {`Left out as noise: ${fmt(view.noise)} events (proxy/VPN lookups, low-value DNS, protocol anomalies and invalid requests to the proxy). Full statistics are in the Excel report.`}
          </Text>
        </>
      )}
      <Drawer isOpen={!!gap && !open} onOpenChange={o => !o && setGap(null)} label="Policy gap" width={760} padding={6}>
        {gap && <GapCard gap={gap} onOpen={setOpen} />}
      </Drawer>
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={900} padding={6}>
        {open && <CasePanel id={open} />}
      </Drawer>
    </VStack>
  );
}

/** The month before the chosen one when it can be compared, for "vs Nov". */
function previous(v: MonthView): string | null {
  const p = v.months[v.months.length - 2];
  return p?.state === 'ok' ? p.month : null;
}

/** What is compared, and what is not and why. */
function describe(v: MonthView): string {
  if (!v.months.length) return 'No logs for this month.';
  const first = v.months[0].month, now = name(v.month, 'long');
  if (v.months.length === 1) return `Only ${now}: there are no logs from the months before it to compare with.`;
  const parts = [`${name(first, 'long')} to ${now}.`];
  if (v.days) parts.push(`${now} logs stop on day ${v.days}, so charts, locations and countries count days 1–${v.days} of every month.`);
  const cut = v.months.find(m => m.state === 'incomplete');
  if (cut) parts.push(`${name(cut.month, 'long')} is left out of the charts: part of its logs is past the retention time.`);
  return parts.join(' ');
}

const Panel = ({title, sub, end, children}: {title: string; sub: string; end?: React.ReactNode; children: React.ReactNode}) => (
  <Card padding={5}>
    <VStack gap={4}>
      <HStack hAlign="between" vAlign="start" gap={3} wrap="wrap">
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>{title}</Heading>
          <Text type="supporting" color="secondary">{sub}</Text>
        </VStack>
        {end}
      </HStack>
      {children}
    </VStack>
  </Card>
);

/** One figure: the chosen month, the change and a bar per month. More is worse for all of them. */
function MeasureCard({m, months}: {m: Measure; months: MonthState[]}) {
  const last = months.length - 1;
  const max = Math.max(1, ...m.values.map(v => v ?? 0));
  const many = months.length > 6;  // no room for a number on every bar
  return (
    <Card padding={5}>
      <VStack gap={3}>
        <Text type="supporting" color="secondary">{m.label}</Text>
        <HStack gap={2} vAlign="center">
          <Heading level={2} accessibilityLevel={3}>{fmt(m.values[last] ?? 0)}</Heading>
          {m.change != null && (
            <Badge variant={m.change > 0 ? 'error' : m.change < 0 ? 'success' : 'neutral'} label={`${signed(m.change)} ${m.change ? 'vs' : 'as'} ${name(months[last - 1].month)}`} />
          )}
        </HStack>
        {months.length > 1 && (
          <div style={{display: 'grid', gridTemplateColumns: `repeat(${months.length}, minmax(0, 1fr))`, gap: many ? 3 : 6, alignItems: 'end'}}>
            {months.map(({month, state}, i) => {
              const v = m.values[i];
              const label = v == null ? '—' : fmt(v);
              return (
                <div key={month} style={{display: 'grid', justifyItems: 'center', gap: 4}}
                  title={`${name(month, 'long')} ${month.slice(0, 4)}: ${v == null ? (state === 'missing' ? 'no logs' : 'incomplete, not compared') : fmt(v)}`}>
                  {(!many || i === last || v === max) && <Text type="supporting" color={i === last ? undefined : 'secondary'} weight={i === last ? 'semibold' : undefined}>{label}</Text>}
                  <div style={{width: '100%', maxWidth: 24, height: v == null ? 0 : Math.max(2, (84 * v) / max), borderRadius: '4px 4px 0 0',
                    background: i === last ? 'var(--color-data-categorical-blue)' : 'var(--color-data-gray-3)'}} />
                  <Text type="supporting" color="secondary">{many ? name(month).slice(0, 1) : name(month)}</Text>
                </div>
              );
            })}
          </div>
        )}
        {m.note && <Text type="supporting" color="secondary">{m.note}</Text>}
      </VStack>
    </Card>
  );
}

function StatusBadge({t}: {t: Tracked}) {
  switch (t.status) {
    case 'new': return <Badge variant="warning" label="New" />;
    case 'back': return <Badge variant="error" label="Back again" />;
    case 'every': return <Badge variant="error" label="Every month" />;
    case 'repeat': return <Badge variant="error" label={`${t.streak} months`} />;
    case 'gone': return <Badge variant="success" label="Gone" />;
    case 'not_yet': return <Badge variant="neutral" label="Not so far" />;
    default: return <Text color="secondary">—</Text>;
  }
}

const KINDS: {value: string; label: string; counted: string}[] = [
  {value: ALL, label: 'Users, domains, threats', counted: ''},
  {value: 'user', label: 'Users', counted: 'events'},
  {value: 'domain', label: 'Malicious domains', counted: 'users'},
  {value: 'threat', label: 'Threats', counted: 'events'},
];

/** Users, malicious domains and threats per month, by what they do over the months. */
function Track({view}: {view: MonthView}) {
  const [kind, setKind] = useState<string>(ALL);
  const {rows, totals} = view.track;
  const used: Record<string, number> = {};
  const shown = rows.filter(r => kind === ALL ? (used[r.kind + r.status] = (used[r.kind + r.status] ?? 0) + 1) <= PER_GROUP : r.kind === kind);
  const total = kind === ALL ? Object.values(totals).reduce((a, b) => a + b, 0) : totals[kind as Tracked['kind']] ?? 0;
  const compared = view.months.length > 1;
  return (
    <Panel title={compared ? 'What is new, what keeps coming back, what is gone' : 'What stands out'}
      sub={`Showing ${fmt(shown.length)} of ${fmt(total)}, most urgent first.${view.days && compared ? ' Earlier months count in full.' : ''} Select one to open its cases.`}
      end={<Selector label="Show" isLabelHidden value={kind} onChange={v => setKind(v ?? ALL)} options={KINDS} width={220} />}>
      <Table density="compact" idKey="key" textOverflow="truncate" data={shown.map(r => ({...r, key: `${r.kind} ${r.name}`})) as any}
        emptyState={<EmptyState title="Nothing stands out" isCompact />} columns={[
          ...(compared ? [{key: 'status', header: 'Status', width: pixel(125), renderCell: (r: any) => <StatusBadge t={r} />}] : []),
          {key: 'name', header: 'What', width: proportional(1), renderCell: (r: any) => <div title={r.name} style={{overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap'}}><Link href={queueLink(r.name)}>{r.name}</Link></div>},
          {key: 'what', header: 'Details', width: proportional(1), renderCell: (r: any) => <span title={r.what}><Text color="secondary">{r.what}</Text></span>},
          {key: 'counted', header: 'Counted', width: pixel(85), renderCell: (r: any) => <Text color="secondary">{KINDS.find(k => k.value === r.kind)!.counted}</Text>},
          ...view.months.map(({month}, i) => ({key: month, header: name(month), align: 'center', width: pixel(view.months.length > 6 ? 62 : 76),
            renderCell: (r: any) => <Cell n={r.counts[i]} max={Math.max(...r.counts.map((c: number | null) => c ?? 0))} />})),
        ] as any} />
    </Panel>
  );
}

/** A count, tinted by its size within the row; empty when nothing was seen, a dash when the month has no logs. */
function Cell({n, max}: {n: number | null; max: number}) {
  return (
    <div style={{height: 26, borderRadius: 4, display: 'grid', placeItems: 'center', border: n ? 'none' : '1px solid var(--color-border)',
      background: n ? `color-mix(in oklab, var(--color-data-categorical-blue) ${Math.round(12 + (30 * n) / max)}%, transparent)` : 'transparent'}}>
      <Text type="supporting" color={n ? undefined : 'secondary'}>{n == null ? '—' : n ? fmt(n) : '·'}</Text>
    </div>
  );
}

function wouldStop(r: Reduction): string {
  if (r.high_allowed) return `${fmt(r.high_allowed)} High/Critical let through`;
  if (r.events) return `${fmt(r.events)} events`;
  return r.allowed ? `${fmt(r.allowed)} let through` : 'Adds inspection';
}

function Fixes({fixes, month, onOpen}: {fixes: Fix[]; month: string; onOpen: (g: Fix) => void}) {
  return (
    <Panel title="What still gets through, and the fix" sub="Policy changes, the one that stops the most serious traffic first. Select one for evidence, rules and cases.">
      <Table density="compact" idKey="id" data={fixes as any} emptyState={<EmptyState title="No policy gap this month" isCompact />} columns={[
        {key: 'fix', header: 'Fix', width: proportional(1), renderCell: (g: any) => <Button size="sm" variant="ghost" label={`${g.id} · ${g.fix}`} onClick={() => onOpen(g)} />},
        {key: 'stops', header: `Would stop in ${name(month, 'long')}`, width: pixel(240), renderCell: (g: any) => <Text weight="semibold">{wouldStop(g.reduction)}</Text>},
        {key: 'effort', header: 'Effort', width: pixel(90)},
        {key: 'months_open', header: 'Months in a row', align: 'end', width: pixel(140), renderCell: (g: any) => fmt(g.months_open)},
      ] as any} />
    </Panel>
  );
}

function Places({title, sub, head, unit, rows, previous, cell}: {title: string; sub: string; head: string; unit: string;
  rows: PlaceRow[]; previous: string | null; cell: (r: PlaceRow) => React.ReactNode}) {
  return (
    <Panel title={title} sub={sub}>
      <Table density="compact" idKey="name" data={rows as any} emptyState={<EmptyState title="None" isCompact />} columns={[
        {key: 'name', header: head, width: proportional(1), renderCell: (r: any) => cell(r)},
        {key: 'now', header: unit, align: 'end', width: pixel(110), renderCell: (r: any) => fmt(r.now)},
        ...(previous ? [{key: 'before', header: `vs ${name(previous)}`, align: 'end', width: pixel(90),
          renderCell: (r: any) => r.now && !r.before ? <Badge variant="warning" label="New" />
            : <Text type="supporting" color={r.now > r.before ? undefined : 'secondary'} weight={r.now > r.before ? 'semibold' : undefined}>{signed(r.now - r.before)}</Text>}] : []),
      ] as any} />
    </Panel>
  );
}

function reductionParts(r: Reduction): string[] {
  const parts: string[] = [];
  if (r.events) parts.push(`${fmt(r.events)} fewer threat events`);
  if (r.allowed) parts.push(`${fmt(r.allowed)} fewer allowed (${fmt(r.high_allowed)} High/Critical)`);
  if (r.cases) parts.push(`${fmt(r.cases)} ${r.cases === 1 ? 'case' : 'cases'} fully covered`);
  return parts;
}

function GapCard({gap, onOpen}: {gap: Gap; onOpen: (id: string) => void}) {
  return (
    <Card>
      <VStack gap={2}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Badge variant={GAP_BADGE[gap.severity]} label={gap.severity} />
          <Text type="supporting" color="secondary">{gap.id}</Text>
          <Text weight="semibold">{gap.title}</Text>
        </HStack>
        <Text>{gap.evidence}</Text>
        <Text><b>Recommendation:</b> {gap.recommendation}</Text>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Badge variant="neutral" label={`Effort ${gap.effort}`} />
          <Text type="supporting"><b>Expected reduction:</b> {reductionParts(gap.reduction).join(' · ') || 'none: this fix adds inspection rather than removing events'}</Text>
        </HStack>
        {gap.rules.length > 0 && (
          <HStack gap={1} vAlign="center" wrap="wrap"><Text type="supporting" color="secondary">Rules:</Text>{gap.rules.map(r => <Token key={r} size="sm" label={r} />)}</HStack>
        )}
        {gap.indicators && gap.indicators.length > 0 && (
          <HStack gap={1} vAlign="center" wrap="wrap"><Text type="supporting" color="secondary">Indicators:</Text>{gap.indicators.slice(0, 10).map(r => <Token key={r} size="sm" label={r} />)}</HStack>
        )}
        {gap.locations && gap.locations.length > 0 && (
          <VStack gap={1}>
            {gap.locations.slice(0, 5).map(l => (
              <Text key={l.threat} type="supporting"><b>{l.threat}</b>: allowed at {l.allowed_at.join(', ')} ({fmt(l.allowed_logs)} logs), blocked at {l.blocked_at.join(', ')}</Text>
            ))}
          </VStack>
        )}
        {gap.case_ids.length > 0 && (
          <HStack gap={1} vAlign="center" wrap="wrap">
            <Text type="supporting" color="secondary">Example cases:</Text>
            {gap.case_ids.map(id => <Button key={id} size="sm" variant="ghost" label={id} onClick={() => onOpen(id)} />)}
          </HStack>
        )}
      </VStack>
    </Card>
  );
}
