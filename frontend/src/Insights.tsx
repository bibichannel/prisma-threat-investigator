import {useEffect, useMemo, useState} from 'react';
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
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Token} from '@astryxdesign/core/Token';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {TabList, Tab} from '@astryxdesign/core/TabList';
import {ResponsiveContainer, LineChart, Line, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip} from 'recharts';
import {api, day, fmt, type Gap, type Geo, type LocationRow, type Overview as OV, type PeriodStats, type Reduction, type Rising, type RisingRow, type Tier, type TrendMonth} from './api';
import {ThreatMap} from './ThreatMap';
import {CasePanel} from './CasePanel';
import {InboundTargets, Mitre, SeverityAction, SpecialIocs} from './Impact';
import {LegendItem, PageHeader, Stat, TIER} from './ui';

const GAP_BADGE: Record<Gap['severity'], 'error' | 'warning' | 'neutral'> = {High: 'error', Medium: 'warning', Low: 'neutral'};
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

function monthRange(m: string): [string, string] {
  const [y, mo] = m.split('-').map(Number);
  const last = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  return [`${m}-01`, `${m}-${String(last).padStart(2, '0')}`];
}

const ALL = '__all__';
const monthShort = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleString('en-US', {month: 'short', timeZone: 'UTC'});
const axis = {fontSize: 11, fill: 'var(--color-text-secondary)'};

function change(now: number | null | undefined, before: number | null | undefined) {
  if (now == null || before == null) return undefined;
  if (before === 0) return now ? 'none the month before' : 'same as the month before';
  const pct = Math.round((100 * (now - before)) / before);
  return `${pct > 0 ? '+' : ''}${pct}% vs the month before`;
}

export function Insights({tenant}: {tenant: string}) {
  const [months, setMonths] = useState<string[] | null>(null);
  const [month, setMonth] = useState<string | null>(null);
  const [location, setLocation] = useState<string>(ALL);
  const [sites, setSites] = useState<LocationRow[] | null>(null);
  const [gaps, setGaps] = useState<Gap[] | null>(null);
  const [stats, setStats] = useState<PeriodStats | null>(null);
  const [geo, setGeo] = useState<Geo | null>(null);
  const [trend, setTrend] = useState<TrendMonth[] | null>(null);
  const [rising, setRising] = useState<Rising | null>(null);
  const [cut, setCut] = useState<Reduction | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [ov, setOv] = useState<OV | null>(null);
  const [view, setView] = useState<string>('cases');
  const loc = location === ALL ? undefined : location;
  useEffect(() => {
    api.overview(tenant).then(o => {
      setOv(o);
      const ms = o.months.map(m => m.month).reverse();
      setMonths(ms); setMonth(ms[0] ?? null); setLocation(ALL);
    }).catch(e => setErr(String(e.message ?? e)));
  }, [tenant]);
  useEffect(() => {
    if (!month) return;
    const [from, to] = monthRange(month);
    let alive = true;
    api.locations(tenant, from, to).then(s => alive && setSites(s)).catch(e => setErr(String(e.message ?? e)));
    return () => { alive = false; };
  }, [tenant, month]);
  useEffect(() => {
    if (!month) return;
    const [from, to] = monthRange(month);
    setGaps(null); setStats(null); setGeo(null); setRising(null); setCut(null);
    let alive = true;  // a slower answer for an earlier choice must not overwrite the current one
    Promise.all([api.gaps(tenant, from, to, loc), api.stats(tenant, from, to, loc), api.geo(tenant, from, to, loc), api.rising(tenant, month, loc), api.gapReduction(tenant, from, to, loc)])
      .then(([g, s, m, r, c]) => { if (alive) { setGaps(g); setStats(s); setGeo(m); setRising(r); setCut(c); } }).catch(e => setErr(String(e.message ?? e)));
    return () => { alive = false; };
  }, [tenant, month, loc]);
  useEffect(() => {
    setTrend(null);
    let alive = true;
    api.trend(tenant, loc).then(t => alive && setTrend(t)).catch(e => setErr(String(e.message ?? e)));
    return () => { alive = false; };
  }, [tenant, loc]);

  if (err) return <Banner status="error" title="Could not load insights" description={err} />;
  if (!months) return <Spinner />;
  if (!months.length) return <EmptyState title="No logs for this tenant yet" />;
  const upTo = (trend ?? []).filter(m => !month || m.month <= month);
  const cur = upTo[upTo.length - 1];
  const prev = upTo.length > 1 ? upTo[upTo.length - 2] : undefined;
  const fixed = cur && prev ? prev.gaps.filter(g => !cur.gaps.includes(g)) : [];
  const siteOptions = [{value: ALL, label: 'All locations'}, ...(sites ?? []).map(s => ({value: s.location, label: s.location}))];
  return (
    <VStack gap={6}>
      <PageHeader title="Insights" help="insights-reports/insights" sub={`How ${tenant} is doing. Cases and Logs are separate tabs. Material for the customer report.`}
        end={<HStack gap={2} wrap="wrap">
          <Selector label="Prisma Access location" isLabelHidden value={location} onChange={v => setLocation(v ?? ALL)} options={siteOptions} width={220} />
          <Selector label="Month" isLabelHidden value={month} onChange={setMonth} options={months} width={140} />
        </HStack>} />
      <TabList value={view} onChange={setView} hasDivider>
        <Tab value="cases" label="Cases" endContent={stats ? <Text type="supporting" color="secondary">{fmt(stats.kpis.cases.P1 + stats.kpis.cases.P2 + stats.kpis.cases.P3)}</Text> : undefined} />
        <Tab value="logs" label="Logs" endContent={stats ? <Text type="supporting" color="secondary">{fmt(stats.kpis.logs)}</Text> : undefined} />
      </TabList>
      {!gaps || !stats || !geo ? <Spinner /> : view === 'cases' ? (
        <>
          <Section sub="Cases opened from this month's logs: how many, how fast they got a verdict, and what they involve." />
          <Grid columns={{minWidth: 180, max: 4, repeat: 'fit'}} gap={4}>
            <Stat label="P1 cases" value={fmt(stats.kpis.cases.P1)} hint={change(cur?.cases.P1, prev?.cases.P1)} />
            <Stat label="P2 cases" value={fmt(stats.kpis.cases.P2)} hint={change(cur?.cases.P2, prev?.cases.P2)} />
            <Stat label="Median time to verdict" value={cur?.mttr_hours == null ? '—' : `${cur.mttr_hours} h`}
              hint={cur ? `${fmt(cur.decided)} cases decided` : undefined} />
            <Stat label="False positive rate" value={cur?.false_positive_rate == null ? '—' : `${cur.false_positive_rate}%`}
              hint="Share of decided cases closed as false positive" />
          </Grid>
          <Trend months={upTo} charts={CASE_TRENDS} />
          <Mitre rows={stats.mitre} />
          {rising && <RisingTables rising={rising} />}
          {ov && <>
            <AllLogsNote ov={ov} />
            <SpecialIocs iocs={ov.impact.special_iocs} />
          </>}
        </>
      ) : (
        <>
          <Section sub="What this month's threat logs show: volume, policy gaps, where threats hit and when." />
          <Grid columns={{minWidth: 180, max: 4, repeat: 'fit'}} gap={4}>
            <Stat label="Threat logs" value={fmt(stats.kpis.logs)} hint={change(cur?.logs, prev?.logs)} />
            <Stat label="High/Critical allowed" value={fmt(stats.kpis.high_allowed)} hint={change(cur?.high_allowed, prev?.high_allowed)} />
            <Stat label="High/Critical blocked" value={fmt(stats.kpis.high_blocked)} hint="Stopped by the firewall" />
            <Stat label="Policy gaps" value={fmt(gaps.length)} hint={fixed.length ? `${fixed.join(', ')} no longer seen` : undefined} />
          </Grid>
          <Trend months={upTo} charts={LOG_TRENDS} />
          <VStack gap={3}>
            <Heading level={4} accessibilityLevel={3}>Policy gaps</Heading>
            {gaps.length === 0 && <Text color="secondary">No policy gap found for this month.</Text>}
            {gaps.length > 0 && cut && <ReductionSummary total={cut} logs={stats.kpis.logs} highAllowed={stats.kpis.high_allowed} />}
            {gaps.map(g => <GapCard key={g.id} gap={g} onOpen={setOpen} />)}
          </VStack>
          <Heading level={4} accessibilityLevel={3}>Where threats hit</Heading>
          {!loc && sites && sites.length > 1 && <Locations rows={sites} onPick={setLocation} />}
          <ThreatMap geo={geo} />
          <Heading level={4} accessibilityLevel={3}>Statistics</Heading>
          <Categories rows={stats.categories} />
          <HourOfWeek week={stats.hour_of_week} />
          <SeverityAction cells={stats.severity_action} />
          <Card>
            <VStack gap={2}>
              <Heading level={4} accessibilityLevel={3}>Top users / hosts</Heading>
              <Table density="compact" idKey="entity" data={stats.top_users as any} columns={[
                {key: 'entity', header: 'User / host', width: proportional(1)},
                {key: 'logs', header: 'Logs', align: 'end', width: pixel(120), renderCell: (r: any) => fmt(r.logs)},
                {key: 's', header: '% of month', align: 'end', width: pixel(110), renderCell: (r: any) => `${((100 * r.logs) / Math.max(1, stats.kpis.logs)).toFixed(1)}%`},
              ] as any} />
            </VStack>
          </Card>
          {ov && <>
            <AllLogsNote ov={ov} />
            <InboundTargets rows={ov.impact.inbound_targets} />
            <LogVolume ov={ov} />
          </>}
        </>
      )}
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={760} padding={6}>
        {open && <CasePanel id={open} />}
      </Drawer>
    </VStack>
  );
}

function Section({sub}: {sub: string}) {
  return <Text type="supporting" color="secondary">{sub}</Text>;
}

/** Marks where the cards that cover every log of the tenant start: the month and location filters don't apply to them. */
function AllLogsNote({ov}: {ov: OV}) {
  return (
    <HStack gap={2} vAlign="center" wrap="wrap">
      <Badge variant="neutral" label="All months" />
      <Text type="supporting" color="secondary">{`The cards below cover all logs of the tenant, ${day(ov.period[0])} → ${day(ov.period[1])}. The month and location filters do not apply.`}</Text>
    </HStack>
  );
}

/** Daily logs per tier and the busiest log sources, over every log of the tenant. */
function LogVolume({ov}: {ov: OV}) {
  const barAxis = {fontSize: 12, fill: 'var(--color-text-secondary)'};
  return (
    <VStack gap={4}>
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={3}>Daily logs by priority</Heading>
        <Grid columns={{minWidth: 300, max: 3, repeat: 'fit'}} gap={4}>
          {(['P1', 'P2', 'P3'] as Tier[]).map(t => (
            <Card key={t}>
              <VStack gap={2}>
                <HStack hAlign="between"><LegendItem color={TIER[t].color} label={TIER[t].label} /><Text type="supporting" color="secondary">{fmt(ov.tier_logs[t])} logs</Text></HStack>
                <ResponsiveContainer width="100%" height={140}>
                  <BarChart data={ov.daily} margin={{top: 5, right: 4, left: 0, bottom: 0}}>
                    <CartesianGrid vertical={false} stroke="var(--color-border)" />
                    <XAxis dataKey="day" tick={barAxis} axisLine={false} tickLine={false} tickFormatter={d => d.slice(5)} minTickGap={24} />
                    <YAxis tick={barAxis} axisLine={false} tickLine={false} width={48} tickFormatter={fmt} />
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
          <Heading level={4} accessibilityLevel={3}>Top log sources</Heading>
          <Table density="compact" idKey="entity" data={ov.top_entities as any} columns={[
            {key: 'entity', header: 'User / host'},
            {key: 'logs', header: 'Logs', align: 'end', width: pixel(120), renderCell: (r: any) => fmt(r.logs)},
            {key: 's', header: '% tenant', align: 'end', width: pixel(100), renderCell: (r: any) => `${((100 * r.logs) / ov.logs).toFixed(1)}%`},
          ] as any} />
        </VStack>
      </Card>
    </VStack>
  );
}

type TrendChart = {key: string; title: string; value: (m: TrendMonth) => number | null; unit?: string};
const CASE_TRENDS: TrendChart[] = [
  {key: 'p1p2', title: 'P1 + P2 cases', value: m => m.cases.P1 + m.cases.P2},
  {key: 'fp', title: 'False positive rate', value: m => m.false_positive_rate, unit: '%'},
  {key: 'benign', title: 'Benign rate', value: m => m.benign_rate, unit: '%'},
  {key: 'mttr', title: 'Median hours to verdict', value: m => m.mttr_hours, unit: ' h'},
];
const LOG_TRENDS: TrendChart[] = [
  {key: 'logs', title: 'Threat logs', value: m => m.logs},
  {key: 'high_allowed', title: 'High/Critical allowed', value: m => m.high_allowed},
];

function Trend({months, charts, quiet}: {months: TrendMonth[]; charts: TrendChart[]; quiet?: boolean}) {
  if (months.length < 2) {
    if (quiet) return null;  // the Cases section already said why there is no trend
    return <Text type="supporting" color="secondary">The trend appears once there are two months of logs; raw logs are kept for 3 months.</Text>;
  }
  return (
    <VStack gap={2}>
      <Heading level={4} accessibilityLevel={3}>Trend</Heading>
      <Grid columns={{minWidth: 220, max: 4, repeat: 'fit'}} gap={4}>
        {charts.map(c => {
          const data = months.map(m => ({month: m.month, v: c.value(m)}));
          const empty = data.every(d => d.v == null);
          return (
            <Card key={c.key}>
              <VStack gap={1}>
                <Text type="supporting" color="secondary">{c.title}</Text>
                {empty ? (
                  <div style={{height: 110, display: 'grid', placeItems: 'center'}}>
                    <Text type="supporting" color="secondary">No verdicts recorded yet</Text>
                  </div>
                ) : <ResponsiveContainer width="100%" height={110}>
                  <LineChart data={data} margin={{top: 6, right: 8, left: 0, bottom: 0}}>
                    <CartesianGrid vertical={false} stroke="var(--color-border)" />
                    <XAxis dataKey="month" tick={axis} axisLine={false} tickLine={false} tickFormatter={monthShort} />
                    <YAxis tick={axis} axisLine={false} tickLine={false} width={40} tickFormatter={fmt} />
                    <Tooltip formatter={(v: number) => [v == null ? '—' : `${fmt(v)}${c.unit ?? ''}`, c.title]} />
                    <Line dataKey="v" stroke="var(--color-data-categorical-blue)" strokeWidth={2} dot={{r: 4}} connectNulls isAnimationActive={false} />
                  </LineChart>
                </ResponsiveContainer>}
              </VStack>
            </Card>
          );
        })}
      </Grid>
    </VStack>
  );
}

function Locations({rows, onPick}: {rows: LocationRow[]; onPick: (loc: string) => void}) {
  return (
    <Card>
      <VStack gap={2}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>Prisma Access locations</Heading>
          <Text type="supporting" color="secondary">Where the traffic entered Prisma Access: mobile-user regions, remote networks (branches) and service connections. Pick one to see only that site.</Text>
        </VStack>
        <Table density="compact" idKey="location" data={rows as any} textOverflow="truncate" columns={[
          {key: 'location', header: 'Location', width: proportional(1), renderCell: (r: LocationRow) => <Button size="sm" variant="ghost" label={r.location} onClick={() => onPick(r.location)} />},
          {key: 'logs', header: 'Logs', align: 'end', width: pixel(100), renderCell: (r: LocationRow) => fmt(r.logs)},
          {key: 'users', header: 'Users / hosts', align: 'end', width: pixel(110), renderCell: (r: LocationRow) => fmt(r.users)},
          {key: 'high_allowed', header: 'High/Crit. allowed', align: 'end', width: pixel(140), renderCell: (r: LocationRow) => r.high_allowed ? <Badge variant="error" label={fmt(r.high_allowed)} /> : <Text color="secondary">0</Text>},
          {key: 'p1', header: 'P1', align: 'end', width: pixel(70), renderCell: (r: LocationRow) => fmt(r.cases.P1)},
          {key: 'p2', header: 'P2', align: 'end', width: pixel(70), renderCell: (r: LocationRow) => fmt(r.cases.P2)},
        ] as any} />
      </VStack>
    </Card>
  );
}

function ReductionSummary({total, logs, highAllowed}: {total: Reduction; logs: number; highAllowed: number}) {
  const pct = (n: number, of: number, what: string) => of ? `${Math.round((100 * n) / of)}% of ${what}` : undefined;
  return (
    <Card>
      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>If every fix had been in place this month</Heading>
          <Text type="supporting" color="secondary">Expected reduction of all the gaps below together; a log that two gaps cover is counted once.</Text>
        </VStack>
        <Grid columns={{minWidth: 160, max: 4, repeat: 'fit'}} gap={4}>
          <Stat label="Fewer threat events" value={fmt(total.events)} hint={pct(total.events, logs, "the month's logs")} />
          <Stat label="Fewer allowed events" value={fmt(total.allowed)} />
          <Stat label="Fewer High/Critical allowed" value={fmt(total.high_allowed)} hint={pct(total.high_allowed, highAllowed, 'those let through')} />
          <Stat label="Cases fully covered" value={fmt(total.cases)} />
        </Grid>
      </VStack>
    </Card>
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

function changeCell(r: RisingRow) {
  if (r.new) return <Badge variant="warning" label="New" />;
  if (!r.change) return <Text color="secondary">0</Text>;
  const pct = r.change_pct == null ? '' : ` (${r.change_pct > 0 ? '+' : ''}${Math.round(r.change_pct)}%)`;
  return <Text color={r.change > 0 ? undefined : 'secondary'} weight={r.change > 0 ? 'semibold' : undefined}>{`${r.change > 0 ? '+' : ''}${fmt(r.change)}${pct}`}</Text>;
}

/** MITRE techniques and threat names (malware families) of this month against the month before. */
function RisingTables({rising}: {rising: Rising}) {
  const counts = [
    {key: 'logs', header: monthShort(rising.month), align: 'end', width: pixel(90), renderCell: (r: RisingRow) => fmt(r.logs)},
    {key: 'previous_logs', header: rising.previous ? monthShort(rising.previous) : 'Month before', align: 'end', width: pixel(110), renderCell: (r: RisingRow) => rising.previous ? fmt(r.previous_logs) : '—'},
    {key: 'change', header: 'Change', align: 'end', width: pixel(130), renderCell: changeCell},
  ];
  return (
    <Card>
      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>Rising since last month</Heading>
          <Text type="supporting" color="secondary">{rising.previous
            ? 'Logs per attacker technique and per threat name (malware family), this month against the month before. Biggest rise first; noise categories are left out.'
            : 'There are no logs for the month before, so everything shows as new. The comparison starts with the second month of logs.'}</Text>
        </VStack>
        {rising.techniques.length === 0 && rising.threats.length === 0 ? <Text color="secondary">No technique or threat this month.</Text> : (
          <Grid columns={{minWidth: 560, max: 2, repeat: 'fit'}} gap={4}>
            <Table density="compact" idKey="technique" data={rising.techniques as any} textOverflow="truncate" columns={[
              {key: 'technique', header: 'MITRE technique', width: proportional(1), renderCell: (r: Rising['techniques'][number]) => <span title={r.name}>{`${r.technique} ${r.name}`}</span>},
              ...counts,
            ] as any} />
            <Table density="compact" idKey="threat" data={rising.threats as any} textOverflow="truncate" columns={[
              {key: 'threat', header: 'Threat name', width: proportional(1), renderCell: (r: Rising['threats'][number]) => <span title={`${r.threat} · ${r.category}`}>{r.threat}</span>},
              ...counts,
            ] as any} />
          </Grid>
        )}
      </VStack>
    </Card>
  );
}

function Categories({rows}: {rows: PeriodStats['categories']}) {
  return (
    <Card>
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={2}>Threat categories</Heading>
        <Table density="compact" idKey="category" data={rows as any} columns={[
          {key: 'category', header: 'Category', width: proportional(1)},
          {key: 'logs', header: 'Logs', align: 'end', width: pixel(110), renderCell: (r: any) => fmt(r.logs)},
          {key: 'cases', header: 'Cases', align: 'end', width: pixel(90), renderCell: (r: any) => fmt(r.cases)},
          {key: 'allowed', header: 'Allowed logs', align: 'end', width: pixel(120), renderCell: (r: any) => r.allowed ? <Badge variant="error" label={fmt(r.allowed)} /> : <Text color="secondary">0</Text>},
        ] as any} />
      </VStack>
    </Card>
  );
}

function HourOfWeek({week}: {week: number[][]}) {
  const max = useMemo(() => Math.max(1, ...week.flat()), [week]);
  const shade = (n: number) => n ? `color-mix(in oklab, var(--color-data-categorical-blue) ${Math.round(8 + 72 * Math.log10(n + 1) / Math.log10(max + 1))}%, transparent)` : 'transparent';
  return (
    <Card>
      <VStack gap={2}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>When threats happen (UTC)</Heading>
          <Text type="supporting" color="secondary">Logs per weekday and hour; darker means more. Activity at night or on weekends deserves a look.</Text>
        </VStack>
        <div style={{overflowX: 'auto'}}>
          <table style={{borderCollapse: 'separate', borderSpacing: 2, fontSize: 11}}>
            <thead><tr><th />{Array.from({length: 24}, (_, h) => <th key={h} style={{fontWeight: 400, width: 26}}><Text type="supporting" color="secondary">{h}</Text></th>)}</tr></thead>
            <tbody>
              {week.map((row, d) => (
                <tr key={d}>
                  <th style={{fontWeight: 500, paddingInlineEnd: 6, textAlign: 'start'}}><Text type="supporting">{DAYS[d]}</Text></th>
                  {row.map((n, h) => <td key={h} title={`${DAYS[d]} ${h}:00 · ${fmt(n)} logs`} style={{height: 22, borderRadius: 3, background: shade(n), border: '1px solid var(--color-border)'}} />)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </VStack>
    </Card>
  );
}
