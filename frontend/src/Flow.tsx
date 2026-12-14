import {useCallback, useRef, useState, type ReactNode} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {Text} from '@astryxdesign/core/Text';
import {Badge} from '@astryxdesign/core/Badge';
import {Token} from '@astryxdesign/core/Token';
import {fmt, type Flow, type Ioc} from './api';
import {VerdictBadge} from './Iocs';

export type FlowPick = {column: number; name: string};
type Kind = 'allowed' | 'sinkhole' | 'blocked';
type Row = {name: string; value: number; kind?: Kind; other: boolean; count: number; ioc?: Ioc; where?: string[]; iocKey?: string};

const ROW = 40;  // px per source/destination row; connectors start from these fixed positions
const GUTTER = 48;
const LOC_GUTTER = 36;
const KINDS: Kind[] = ['allowed', 'sinkhole', 'blocked'];
const OUTCOME: Record<Kind, {color: string; badge: 'red' | 'orange' | 'green'; label: string; legend: string}> = {
  allowed: {color: 'var(--color-data-categorical-red)', badge: 'red', label: 'let through',
    legend: 'Let through'},
  sinkhole: {color: 'var(--color-data-categorical-orange)', badge: 'orange', label: 'sinkholed',
    legend: 'Sinkholed (DNS answer replaced)'},
  blocked: {color: 'var(--color-data-categorical-green)', badge: 'green', label: 'blocked',
    legend: 'Blocked'},
};
const NEUTRAL = 'var(--color-data-categorical-blue)';
const DEFAULT_RULES = /^(intrazone|interzone)-default$/;
const OTHER = /^(\d+) other (locations|sources|destinations)$/;
const plural = (n: number, word: string, many = `${word}s`) => `${fmt(n)} ${n === 1 ? word : many}`;

function rowsOf(flow: Flow, column: number): Row[] {
  const value = new Map<number, number>();
  const kinds = new Map<number, Set<Kind>>();
  flow.links.forEach(l => {
    const src = flow.nodes[l.source], dst = flow.nodes[l.target];
    if (column === 0 && src.column === 0) value.set(l.source, (value.get(l.source) ?? 0) + l.value);
    if (dst.column === column) {
      value.set(l.target, (value.get(l.target) ?? 0) + l.value);
      if (src.kind) kinds.set(l.target, (kinds.get(l.target) ?? new Set()).add(src.kind));
    }
  });
  return flow.nodes.map((n, i) => ({n, i})).filter(({n}) => n.column === column).map(({n, i}) => {
    const k = kinds.get(i);
    // a destination is as bad as the worst thing that happened to it
    const kind: Kind | undefined = n.kind ?? (!k ? undefined : k.has('allowed') ? 'allowed' : k.has('sinkhole') ? 'sinkhole' : 'blocked');
    const other = OTHER.exec(n.name);
    return {name: n.name, value: value.get(i) ?? 0, kind, other: !!other, count: other ? Number(other[1]) : 1,
      where: n.locations, iocKey: n.ioc && `${n.ioc.type}:${n.ioc.value}`};
  });
}

/** Where the traffic of a case came from, what Prisma Access decided, and where it went, over every log of the case.
 * Click a row to filter the evidence table. */
export function TrafficFlow({flow, iocs, inbound, isDns, entity, pick, onPick}: {
  flow: Flow; iocs: Ioc[]; inbound: boolean; isDns: boolean; entity: string; pick: FlowPick | null;
  onPick: (p: FlowPick | null) => void;
}) {
  const [cardHeight, setCardHeight] = useState(0);
  const observer = useRef<ResizeObserver | null>(null);
  const box = useCallback((el: HTMLDivElement | null) => {  // attaches whenever the card mounts
    observer.current?.disconnect();
    if (!el) return;
    observer.current = new ResizeObserver(([e]) => setCardHeight(e.contentRect.height));
    observer.current.observe(el);
  }, []);
  if (!flow.links.length) return null;

  const locations = rowsOf(flow, 0), sources = rowsOf(flow, 1), apps = rowsOf(flow, 2), actions = rowsOf(flow, 3);
  const locLinks = flow.links.filter(l => flow.nodes[l.source].column === 0)
    .map(l => ({from: locations.findIndex(r => r.name === flow.nodes[l.source].name),
                to: sources.findIndex(r => r.name === flow.nodes[l.target].name), value: l.value}));
  // the threat-intel verdict of each destination: the backend says which case IOC a destination stands for
  const byKey = new Map(iocs.map(i => [`${i.type}:${i.value}`, i]));
  const dests = rowsOf(flow, 4).map(r => ({...r, ioc: r.iocKey ? byKey.get(r.iocKey) : undefined}));
  const total = flow.total;
  const byKind = (k: Kind) => actions.filter(a => a.kind === k).reduce((s, a) => s + a.value, 0);
  const height = Math.max(cardHeight, Math.max(locations.length, sources.length, dests.length) * ROW);
  const picked = (column: number, name: string) => pick?.column === column && pick?.name === name;
  const toggle = (column: number, name: string) => onPick(picked(column, name) ? null : {column, name});

  const nSrc = sources.reduce((s, r) => s + r.count, 0), nDst = dests.reduce((s, r) => s + r.count, 0);
  const summary = `${plural(total, isDns ? 'DNS query' : 'log', isDns ? 'DNS queries' : 'logs')} from `
    + `${plural(nSrc, inbound ? 'internet address' : 'internal IP', inbound ? 'internet addresses' : 'internal IPs')} to `
    + `${plural(nDst, inbound ? 'target' : isDns ? 'domain' : 'destination')}: `
    + KINDS.filter(k => byKind(k) > 0).map(k => `${fmt(byKind(k))} ${OUTCOME[k].label}`).join(', ') + '.';

  return (
    <VStack gap={3}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Heading level={4} accessibilityLevel={3}>Traffic flow</Heading>
        <Badge variant={inbound ? 'purple' : 'blue'} label={inbound ? 'Inbound' : 'Outbound'} />
        <Text type="supporting" color="secondary">
          {inbound ? 'Internet → Prisma Access → internal server' : 'Internal network → Prisma Access → internet'}
        </Text>
      </HStack>
      <Text color="secondary">{summary}</Text>

      <div style={{display: 'grid', rowGap: 8, gridTemplateColumns:
        `minmax(0,1fr) ${LOC_GUTTER}px minmax(0,0.8fr) ${GUTTER}px minmax(0,0.85fr) ${GUTTER}px minmax(0,1.25fr)`}}>
        <ColumnHead title={inbound ? '1 · Attacker country' : '1 · Location'}
          hint={inbound ? 'where the attack came from' : 'Prisma Access site or region the user connected through'} />
        <div />
        <ColumnHead title={inbound ? '2 · Attackers' : '2 · Internal source IPs'}
          hint={inbound ? 'public IPs that sent the traffic' : `machines used by ${entity}`} />
        <div />
        <ColumnHead title="3 · Prisma Access decision" hint="traffic type and action" />
        <div />
        <ColumnHead title={inbound ? '4 · Targeted server' : isDns ? '4 · Queried domains' : '4 · Destinations'}
          hint={inbound ? 'internal IP:port that was attacked · its Prisma Access location' : isDns ? 'with threat-intel verdict once enriched' : 'with threat-intel verdict once enriched'} />

        <Rows rows={locations} height={height} column={0} total={total} picked={picked} toggle={toggle} />
        <LinkBands left={locations} right={sources} links={locLinks} height={height} total={total} />
        <Rows rows={sources} height={height} column={1} total={total} picked={picked} toggle={toggle} />
        <Connectors rows={sources} height={height} total={total} side="left" />
        <div style={{height, display: 'flex', alignItems: 'center'}}>
          <div ref={box} style={{width: '100%'}}>
            <Decision apps={apps} actions={actions} picked={picked} toggle={toggle} />
          </div>
        </div>
        <Connectors rows={dests} height={height} total={total} side="right" />
        <Rows rows={dests} height={height} column={4} total={total} picked={picked} toggle={toggle} />
      </div>

      <HStack gap={4} wrap="wrap">
        {KINDS.map(k => (
          <HStack key={k} gap={1} vAlign="center">
            <span style={{width: 10, height: 10, borderRadius: 2, background: OUTCOME[k].color, display: 'inline-block'}} />
            <Text type="supporting" color="secondary">{OUTCOME[k].legend}</Text>
          </HStack>
        ))}
      </HStack>
      <RuleNote rules={flow.rules} />
      {pick && (
        <HStack gap={2} vAlign="center">
          <Text type="supporting" color="secondary">Evidence filtered by</Text>
          <Token size="sm" label={`${flow.columns[pick.column]}: ${pick.name}`}
            onRemove={() => onPick(null)} />
        </HStack>
      )}
    </VStack>
  );
}

function ColumnHead({title, hint}: {title: string; hint: string}) {
  return (
    <VStack gap={0}>
      <Text weight="semibold" type="supporting">{title}</Text>
      <Text type="supporting" color="secondary">{hint}</Text>
    </VStack>
  );
}

function Rows({rows, height, column, total, picked, toggle}: {
  rows: Row[]; height: number; column: number; total: number;
  picked: (c: number, n: string) => boolean; toggle: (c: number, n: string) => void;
}) {
  const left = column === 1;  // source IPs sit against the decision card
  return (
    <div style={{height, paddingTop: Math.max((height - rows.length * ROW) / 2, 0), boxSizing: 'border-box'}}>
      {rows.map(r => {
        const on = picked(column, r.name);
        return (
          <div key={r.name} onClick={() => !r.other && toggle(column, r.name)}
            style={{height: ROW, display: 'flex', flexDirection: 'column', justifyContent: 'center', gap: 4, padding: '0 8px',
              borderRadius: 6, cursor: r.other ? 'default' : 'pointer', boxSizing: 'border-box',
              background: on ? 'var(--color-background-muted)' : undefined}}>
            <div style={{display: 'flex', gap: 8, justifyContent: 'space-between', flexDirection: left ? 'row-reverse' : 'row'}}>
              <Text type="supporting" weight={on ? 'semibold' : undefined} maxLines={1}>
                <span style={{fontStyle: r.other ? 'italic' : undefined}}>{r.name}</span>
                {r.where && <span style={{color: 'var(--color-text-secondary)'}}> · {r.where.join(', ')}</span>}
              </Text>
              <HStack gap={1} vAlign="center">
                {r.ioc?.enrichment && r.ioc.enrichment.verdict !== 'unknown' && <VerdictBadge ioc={r.ioc} />}
                <Text type="supporting" color="secondary">{fmt(r.value)}</Text>
              </HStack>
            </div>
            <div style={{height: 4, borderRadius: 2, background: 'var(--color-background-muted)', display: 'flex',
              justifyContent: left ? 'flex-end' : 'flex-start'}}>
              <div style={{width: `${Math.max(3, (100 * r.value) / total)}%`, borderRadius: 2,
                background: r.kind ? OUTCOME[r.kind].color : NEUTRAL}} />
            </div>
          </div>
        );
      })}
    </div>
  );
}

/** Bands between two row lists (location -> source IP); width = share of the logs. */
function LinkBands({left, right, links, height, total}: {
  left: Row[]; right: Row[]; links: {from: number; to: number; value: number}[]; height: number; total: number;
}) {
  const y = (rows: Row[], i: number) => Math.max((height - rows.length * ROW) / 2, 0) + i * ROW + ROW / 2;
  const mid = LOC_GUTTER / 2;
  return (
    <svg width={LOC_GUTTER} height={height} aria-hidden style={{display: 'block'}}>
      {links.filter(l => l.from >= 0 && l.to >= 0).map(l => {
        const y0 = y(left, l.from), y1 = y(right, l.to);
        return <path key={`${l.from}-${l.to}`} d={`M0,${y0} C${mid},${y0} ${mid},${y1} ${LOC_GUTTER},${y1}`} fill="none"
          stroke={NEUTRAL} strokeOpacity={0.3} strokeWidth={Math.max(2, Math.min(ROW * 0.6, (ROW * 0.6 * l.value) / total * 2))} />;
      })}
    </svg>
  );
}

/** Curves from each row to the decision card, stacked like bands; width = share of the logs. */
function Connectors({rows, height, total, side}: {rows: Row[]; height: number; total: number; side: 'left' | 'right'}) {
  const pad = Math.max((height - rows.length * ROW) / 2, 0);
  const band = Math.min(height * 0.5, 96);  // the bands meet the card on its middle part
  const widths = rows.map(r => Math.max(2, Math.min(ROW * 0.6, (band * r.value) / total)));
  let stack = height / 2 - widths.reduce((a, b) => a + b, 0) / 2;  // centred on the card whatever the clamping
  const mid = GUTTER / 2;
  return (
    <svg width={GUTTER} height={height} aria-hidden style={{display: 'block'}}>
      {rows.map((r, i) => {
        const w = widths[i];
        const yRow = pad + i * ROW + ROW / 2, yCard = stack + w / 2;
        stack += w;
        const [y0, y1] = side === 'left' ? [yRow, yCard] : [yCard, yRow];
        return <path key={r.name} d={`M0,${y0} C${mid},${y0} ${mid},${y1} ${GUTTER},${y1}`} fill="none"
          stroke={r.kind ? OUTCOME[r.kind].color : NEUTRAL} strokeOpacity={0.3} strokeWidth={w} />;
      })}
    </svg>
  );
}

function Decision({apps, actions, picked, toggle}: {
  apps: Row[]; actions: Row[]; picked: (c: number, n: string) => boolean; toggle: (c: number, n: string) => void;
}) {
  return (
    <div style={{border: '1px solid var(--color-border)', borderRadius: 10, padding: 12, background: 'var(--color-background-card)'}}>
      <VStack gap={3}>
        <VStack gap={1}>
          <Text type="supporting" color="secondary">Application</Text>
          {apps.map(r => (
            <Choice key={r.name} on={picked(2, r.name)} onClick={() => toggle(2, r.name)}>
              <Text weight="semibold" maxLines={1}>{r.name}</Text>
              <Text type="supporting" color="secondary">{fmt(r.value)}</Text>
            </Choice>
          ))}
        </VStack>
        <VStack gap={1}>
          <Text type="supporting" color="secondary">Action taken</Text>
          {actions.map(a => (
            <VStack key={a.name} gap={0}>
              <Choice on={picked(3, a.name)} onClick={() => toggle(3, a.name)}>
                <Badge variant={a.kind ? OUTCOME[a.kind].badge : 'neutral'} label={a.name} />
                <Text type="supporting" color="secondary">{fmt(a.value)}</Text>
              </Choice>
            </VStack>
          ))}
        </VStack>
      </VStack>
    </div>
  );
}

/** The matched rule is policy context, not part of the path: one line, with a hint when only a default rule saw it. */
function RuleNote({rules}: {rules: {name: string; logs: number}[]}) {
  if (!rules.length) return null;
  const onlyDefaults = rules.every(r => DEFAULT_RULES.test(r.name));
  return (
    <Text type="supporting" color="secondary">
      Security rule matched: {rules.map(r => `${r.name} (${fmt(r.logs)})`).join(', ')}.
      {onlyDefaults && ` ⚠ Only a built-in default rule covers this traffic: no custom rule matched it. Consider an
        explicit rule with its own security profile and logging.`}
    </Text>
  );
}

function Choice({on, onClick, children}: {on: boolean; onClick: () => void; children: ReactNode}) {
  return (
    <div onClick={onClick} style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8,
      padding: '2px 6px', margin: '0 -6px', borderRadius: 6, cursor: 'pointer',
      background: on ? 'var(--color-background-muted)' : undefined}}>
      {children}
    </div>
  );
}
