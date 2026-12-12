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
import {api, fmt, type Gap, type PeriodStats} from './api';
import {CasePanel} from './CasePanel';
import {Mitre, SeverityAction} from './Impact';
import {PageHeader, Stat} from './ui';

const GAP_BADGE: Record<Gap['severity'], 'error' | 'warning' | 'neutral'> = {High: 'error', Medium: 'warning', Low: 'neutral'};
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

function monthRange(m: string): [string, string] {
  const [y, mo] = m.split('-').map(Number);
  const last = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  return [`${m}-01`, `${m}-${String(last).padStart(2, '0')}`];
}

export function Insights({tenant}: {tenant: string}) {
  const [months, setMonths] = useState<string[] | null>(null);
  const [month, setMonth] = useState<string | null>(null);
  const [gaps, setGaps] = useState<Gap[] | null>(null);
  const [stats, setStats] = useState<PeriodStats | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    api.overview(tenant).then(o => {
      const ms = o.months.map(m => m.month).reverse();
      setMonths(ms); setMonth(ms[0] ?? null);
    }).catch(e => setErr(String(e.message ?? e)));
  }, [tenant]);
  useEffect(() => {
    if (!month) return;
    const [from, to] = monthRange(month);
    setGaps(null); setStats(null);
    Promise.all([api.gaps(tenant, from, to), api.stats(tenant, from, to)])
      .then(([g, s]) => { setGaps(g); setStats(s); }).catch(e => setErr(String(e.message ?? e)));
  }, [tenant, month]);

  if (err) return <Banner status="error" title="Could not load insights" description={err} />;
  if (!months) return <Spinner />;
  if (!months.length) return <EmptyState title="No logs for this tenant yet" />;
  return (
    <VStack gap={6}>
      <PageHeader title="Insights" sub={`Policy gaps and statistics for ${tenant}, per month — the material for the customer report.`}
        end={<Selector label="Month" isLabelHidden value={month} onChange={setMonth} options={months} width={140} />} />
      {!gaps || !stats ? <Spinner /> : (
        <>
          <Grid columns={{minWidth: 180, max: 5, repeat: 'fit'}} gap={4}>
            <Stat label="Threat logs" value={fmt(stats.kpis.logs)} />
            <Stat label="P1 cases" value={fmt(stats.kpis.cases.P1)} />
            <Stat label="P2 cases" value={fmt(stats.kpis.cases.P2)} />
            <Stat label="High/Critical allowed" value={fmt(stats.kpis.high_allowed)} />
            <Stat label="Policy gaps" value={fmt(gaps.length)} />
          </Grid>
          <VStack gap={3}>
            <Heading level={3} accessibilityLevel={2}>Policy gaps</Heading>
            {gaps.length === 0 && <Text color="secondary">No policy gap found for this month.</Text>}
            {gaps.map(g => <GapCard key={g.id} gap={g} onOpen={setOpen} />)}
          </VStack>
          <Heading level={3} accessibilityLevel={2}>Statistics</Heading>
          <Categories rows={stats.categories} />
          <HourOfWeek week={stats.hour_of_week} />
          <SeverityAction cells={stats.severity_action} />
          <Mitre rows={stats.mitre} />
          <Card>
            <VStack gap={2}>
              <Heading level={4} accessibilityLevel={2}>Top users / hosts</Heading>
              <Table density="compact" idKey="entity" data={stats.top_users as any} columns={[
                {key: 'entity', header: 'User / host', width: proportional(1)},
                {key: 'logs', header: 'Logs', align: 'end', width: pixel(120), renderCell: (r: any) => fmt(r.logs)},
                {key: 's', header: '% of month', align: 'end', width: pixel(110), renderCell: (r: any) => `${((100 * r.logs) / Math.max(1, stats.kpis.logs)).toFixed(1)}%`},
              ] as any} />
            </VStack>
          </Card>
        </>
      )}
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={760} padding={6}>
        {open && <CasePanel id={open} />}
      </Drawer>
    </VStack>
  );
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
        {gap.rules.length > 0 && (
          <HStack gap={1} vAlign="center" wrap="wrap"><Text type="supporting" color="secondary">Rules:</Text>{gap.rules.map(r => <Token key={r} size="sm" label={r} />)}</HStack>
        )}
        {gap.indicators && gap.indicators.length > 0 && (
          <HStack gap={1} vAlign="center" wrap="wrap"><Text type="supporting" color="secondary">Indicators:</Text>{gap.indicators.slice(0, 10).map(r => <Token key={r} size="sm" label={r} />)}</HStack>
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
