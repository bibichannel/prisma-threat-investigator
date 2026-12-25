import type React from 'react';
import {Card} from '@astryxdesign/core/Card';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack} from '@astryxdesign/core/HStack';
import {Link} from '@astryxdesign/core/Link';
import {Text} from '@astryxdesign/core/Text';
import {VStack} from '@astryxdesign/core/VStack';
import {fmt, type Impact, type Triage} from './api';

/* Top of the Overview: one card. Left, a ring of the P1/P2 workload with its legend; right, what got through. */

const DIM = 'var(--color-text-secondary)', BAD = 'var(--color-error)';
type Part = {label: string; n: number; color: string; note?: string};

/** The P1/P2 cases as ring segments, in the colours of the tier badges in the table below. */
function workload(t: Triage): Part[] {
  const open = (tier: 'P1' | 'P2', color: string): Part => {
    const {new: fresh, investigating} = t.open[tier];
    return {label: `${tier} open`, n: fresh + investigating, color, note: investigating ? `${fmt(investigating)} investigating` : undefined};
  };
  return [open('P1', BAD), open('P2', 'var(--color-warning)'),
    {label: 'With a verdict', n: t.decided, color: 'var(--color-border-emphasized)', note: `${t.decided_pct}%`}];
}

function Ring({parts, open}: {parts: Part[]; open: number}) {
  const size = 172, stroke = 19, c = size / 2, r = c - stroke / 2, length = 2 * Math.PI * r;
  const shown = parts.filter(p => p.n > 0);
  const total = shown.reduce((sum, p) => sum + p.n, 0);
  const gap = shown.length > 1 ? 4 : 0;
  let start = 0;
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" style={{flexShrink: 0}}
      aria-label={`${fmt(open)} open P1/P2 cases: ${parts.map(p => `${fmt(p.n)} ${p.label}`).join(', ')}`}>
      <g transform={`rotate(-90 ${c} ${c})`} fill="none" strokeWidth={stroke}>
        {total === 0 && <circle cx={c} cy={c} r={r} style={{stroke: 'var(--color-border)'}} />}
        {shown.map(p => {
          const arc = (length * p.n) / total, offset = start;
          start += arc;
          return <circle key={p.label} cx={c} cy={c} r={r} style={{stroke: p.color}}
            strokeDasharray={`${Math.max(3, arc - gap)} ${length}`} strokeDashoffset={-offset} />;
        })}
      </g>
      <text x={c} y={c + 6} textAnchor="middle" style={{fill: 'var(--color-text-primary)', fontSize: 42, fontWeight: 600}}>{fmt(open)}</text>
      <text x={c} y={c + 28} textAnchor="middle" style={{fill: DIM, fontSize: 14}}>open</text>
    </svg>
  );
}

/** One line of either list: a filled row with a large number at the end. */
function Row({label, n, note, color, bad}: {label: string; n: number; note?: string; color?: string; bad?: boolean}) {
  return (
    <div style={{display: 'flex', alignItems: 'center', gap: 10, minHeight: 52, padding: '4px 14px', borderRadius: 8,
      background: 'color-mix(in srgb, var(--color-text-primary) 6%, transparent)'}}>
      {color && <span style={{width: 12, height: 12, borderRadius: 6, background: color, flexShrink: 0}} />}
      <span style={{flex: 1, fontSize: 15, lineHeight: 1.3, fontWeight: 500}}>{label}</span>
      {note && <Text type="supporting" color="secondary">{note}</Text>}
      <span style={{fontSize: 24, lineHeight: 1.25, fontWeight: 600, minWidth: 40, textAlign: 'right', color: bad ? BAD : undefined}}>{fmt(n)}</span>
    </div>
  );
}

function List({title, href, link, children}: {title: string; href: string; link: string; children: React.ReactNode}) {
  return (
    <VStack gap={2} style={{flex: 1, minWidth: 0}}>
      <HStack hAlign="between" vAlign="center">
        <Heading level={4} accessibilityLevel={2}>{title}</Heading>
        <Link href={href}>{link}</Link>
      </HStack>
      {children}
    </VStack>
  );
}

export function OverviewHead({t, impact}: {t: Triage; impact: Impact}) {
  const parts = workload(t);
  const half = {display: 'flex', alignItems: 'center', gap: 24, padding: 24} as const;
  return (
    <Card padding={0}>
      <div style={{display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 460px), 1fr))'}}>
        <div style={half}>
          <Ring parts={parts} open={t.open_p1_p2} />
          <List title="P1/P2 cases" href="#queue" link="Open the queue">
            {parts.map(p => <Row key={p.label} {...p} />)}
          </List>
        </div>
        <div style={half}>
          <List title="Exposure" href="#insights" link="Compare months">
            <Row label="High/Critical logs let through" n={impact.high_allowed} note={`${fmt(impact.high_blocked)} blocked`} bad={impact.high_allowed > 0} />
            <Row label="Likely compromised hosts" n={impact.compromised_hosts} note="have a P1 case" />
            <Row label="Assets attacked from the internet" n={impact.inbound_target_count} note={`by ${fmt(impact.inbound_source_count)} source IPs`} />
          </List>
        </div>
      </div>
    </Card>
  );
}
