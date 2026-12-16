import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {api, fmt, type Outcome, type Topology as T} from './api';
import {VerdictBadge} from './Iocs';
import {LegendItem, TierBadge} from './ui';

// Same colours and words as the traffic flow, so both views read the same way.
const OUTCOME: Record<Outcome, {color: string; legend: string}> = {
  allowed: {color: 'var(--color-data-categorical-red)', legend: 'Let through'},
  sinkhole: {color: 'var(--color-data-categorical-orange)', legend: 'Sinkholed (DNS answer replaced)'},
  blocked: {color: 'var(--color-data-categorical-green)', legend: 'Blocked'},
};
const NEUTRAL = 'var(--color-data-gray-3)';
const WIDTH = 700;
const COL = {case: 0, caseW: 200, threat: 258, threatW: 210, ioc: 520, iocW: 180};
const HEAD = 52;
const CASE_ROW = 56;
const MIN_ROW = 64;
const stroke = (n: number) => Math.max(1.5, Math.min(10, 1.2 * Math.sqrt(n)));
const curve = (x1: number, y1: number, x2: number, y2: number) =>
  `M${x1},${y1} C${x1 + 40},${y1} ${x2 - 40},${y2} ${x2},${y2}`;
const plural = (n: number, word: string) => `${fmt(n)} ${word}${n === 1 ? '' : 's'}`;

function spread<K>(items: K[], height: number) {
  return items.map((_, k) => HEAD + (k + 0.5) * height / Math.max(1, items.length));
}

/** Related cases as three columns, read left to right like the traffic flow: cases, the threats they are about, and
 * the indicators they share. Lines from a case are coloured by what the firewall did; their width is the log count. */
export function Topology({caseId, onOpen}: {caseId: string; onOpen: (id: string) => void}) {
  const [t, setT] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    setT(null); setErr(null);
    api.caseTopology(caseId).then(x => alive && setT(x)).catch(e => alive && setErr(String(e.message ?? e)));
    return () => { alive = false; };
  }, [caseId]);
  if (err) return <Banner status="error" title="Could not load the topology" description={err} />;
  if (!t) return <Spinner />;

  const height = Math.max(t.cases.length * CASE_ROW, t.threats.length * MIN_ROW, t.indicators.length * MIN_ROW);
  const cy = Object.fromEntries(t.cases.map((c, k) => [c.id, HEAD + (k + 0.5) * CASE_ROW]));
  const ty = Object.fromEntries(t.threats.map((x, k) => [x.threat, spread(t.threats, height)[k]]));
  const iy = Object.fromEntries(t.indicators.map((x, k) => [x.value, spread(t.indicators, height)[k]]));
  const total = HEAD + height + 8;
  const col = (x: number, title: string, sub: string) => (
    <div style={{position: 'absolute', left: x, top: 0}}>
      <Text weight="semibold">{title}</Text><br /><Text type="supporting" color="secondary">{sub}</Text>
    </div>
  );
  return (
    <VStack gap={3}>
      {t.let_through.length > 0 && (
        <Banner status="error" title={`${plural(t.let_through.length, 'path')} let through`}
          description={t.let_through.slice(0, 3).map(p => `${p.entity} reached ${p.indicator}${p.rules.length ? ` through ${p.rules.join(', ')}` : ''} (${plural(p.logs, 'log')})`).join('; ')
            + (t.indicators.some(i => i.stopped) ? '. The same indicators were blocked or sinkholed in other cases.' : '.')} />
      )}
      <div style={{overflowX: 'auto'}}>
        <div style={{position: 'relative', width: WIDTH, height: total}}>
          {col(COL.case, '1 · Cases', 'user / host, priority')}
          {col(COL.threat, '2 · Threats', 'what the firewall saw')}
          {col(COL.ioc, '3 · Shared indicators', 'with threat-intel verdict')}
          <svg width={WIDTH} height={total} style={{position: 'absolute', inset: 0}} aria-hidden>
            {t.case_threat.map(e => (
              <path key={`${e.case}-${e.outcome}`} d={curve(COL.case + COL.caseW, cy[e.case], COL.threat, ty[e.threat])}
                stroke={OUTCOME[e.outcome].color} strokeOpacity={0.75} strokeWidth={stroke(e.logs)} fill="none">
                <title>{`${fmt(e.logs)} logs ${OUTCOME[e.outcome].legend.toLowerCase()}`}</title>
              </path>
            ))}
            {t.threat_indicator.map(e => (
              <path key={`${e.threat}-${e.indicator}`} d={curve(COL.threat + COL.threatW, ty[e.threat], COL.ioc - 8, iy[e.indicator])}
                stroke={NEUTRAL} strokeWidth={stroke(e.logs)} fill="none"><title>{`${fmt(e.logs)} logs`}</title></path>
            ))}
          </svg>
          {t.cases.map(c => (
            <button key={c.id} type="button" onClick={() => !c.self && onOpen(c.id)} title={c.self ? 'This case' : `Open ${c.id}`}
              style={{position: 'absolute', left: COL.case, top: cy[c.id] - 23, width: COL.caseW, height: 46, boxSizing: 'border-box',
                display: 'flex', gap: 8, alignItems: 'center', padding: '0 8px', textAlign: 'start', font: 'inherit', color: 'inherit',
                background: 'var(--color-background-surface, var(--color-background))', borderRadius: 8, cursor: c.self ? 'default' : 'pointer',
                border: c.self ? '2px solid var(--color-border-focus, var(--color-data-categorical-blue))' : '1px solid var(--color-border)'}}>
              <TierBadge tier={c.tier} />
              <span style={{minWidth: 0, overflow: 'hidden'}}>
                <Text weight={c.self ? 'semibold' : undefined} maxLines={1}>{c.entity}</Text>
                <Text type="supporting" color="secondary" maxLines={1}>{`${c.id}${c.self ? ' · this case' : ''}`}</Text>
              </span>
            </button>
          ))}
          {t.threats.map(x => (
            <div key={x.threat} title={x.threat} style={{position: 'absolute', left: COL.threat, top: ty[x.threat] - 22, width: COL.threatW, height: 44,
              boxSizing: 'border-box', padding: '4px 10px', borderRadius: 8, border: '1px solid var(--color-border)', background: 'var(--color-background-muted)'}}>
              <Text weight="medium" maxLines={1}>{x.threat}</Text>
              <Text type="supporting" color="secondary" maxLines={1}>{[x.category, x.mitre].filter(Boolean).join(' · ')}</Text>
            </div>
          ))}
          {t.indicators.map(i => (
            <div key={i.value} style={{position: 'absolute', left: COL.ioc, top: iy[i.value] - 20, width: COL.iocW}}>
              <HStack gap={2} vAlign="center"><Text weight="medium" maxLines={1}>{i.value}</Text></HStack>
              <HStack gap={2} vAlign="center"><Text type="supporting" color="secondary">{i.type}</Text><VerdictBadge ioc={i} /></HStack>
            </div>
          ))}
        </div>
      </div>
      <HStack gap={4} wrap="wrap" vAlign="center">
        {(Object.keys(OUTCOME) as Outcome[]).map(k => <LegendItem key={k} color={OUTCOME[k].color} label={OUTCOME[k].legend} />)}
        <Text type="supporting" color="secondary">Line width: number of logs. Click a case to open it.</Text>
      </HStack>
      {t.indicators.length === 0 ? (
        <Text type="supporting" color="secondary">These cases share the threat signature but no indicator.</Text>
      ) : (
        <Table density="compact" idKey="value" data={t.indicators as any} textOverflow="truncate" columns={[
          {key: 'value', header: 'Indicator', width: proportional(1)},
          {key: 'cases', header: 'Cases', align: 'end', width: pixel(70), renderCell: (r: any) => fmt(r.cases)},
          {key: 'allowed', header: 'Let through', align: 'end', width: pixel(190), renderCell: (r: any) => r.allowed
            ? <Badge variant="error" label={`${fmt(r.allowed)} · ${r.allowed_by.join(', ')}`} /> : <Text color="secondary">0</Text>},
          {key: 'stopped', header: 'Blocked / sinkholed', align: 'end', width: pixel(150), renderCell: (r: any) => fmt(r.stopped)},
        ] as any} />
      )}
    </VStack>
  );
}
