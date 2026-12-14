import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {Text} from '@astryxdesign/core/Text';
import {Token} from '@astryxdesign/core/Token';
import {ResponsiveContainer, Sankey, Tooltip} from 'recharts';
import {fmt, type Flow, type FlowNode} from './api';

export type FlowPick = {column: number; name: string};

const KIND_COLOR: Record<string, string> = {
  allowed: 'var(--color-data-categorical-red)',
  sinkhole: 'var(--color-data-categorical-orange)',
  blocked: 'var(--color-data-categorical-green)',
};
const NODE_COLOR = 'var(--color-data-categorical-blue)';
const LINK_COLOR = 'var(--color-border)';
const LABEL_MAX = 34;

const short = (s: string) => (s.length > LABEL_MAX ? `${s.slice(0, LABEL_MAX - 1)}…` : s);
const colorOf = (n?: FlowNode) => (n?.kind ? KIND_COLOR[n.kind] : NODE_COLOR);
const isOther = (n: FlowNode) => / other (sources|destinations)$/.test(n.name);

/** Source → Rule → Action → Destination of every log of the case; band width = log count.
 * Red bands were let through, orange were sinkholed, green were blocked. Click a node to filter the evidence. */
export function TrafficFlow({flow, pick, onPick}: {flow: Flow; pick: FlowPick | null; onPick: (p: FlowPick | null) => void}) {
  if (!flow.links.length) return null;
  const perColumn = flow.columns.map((_, i) => flow.nodes.filter(n => n.column === i).length);
  const height = Math.max(180, Math.max(...perColumn) * 30 + 40);
  const data = {nodes: flow.nodes.map(n => ({...n})), links: flow.links.map(l => ({...l}))};

  const Node = (p: any) => {
    const n: FlowNode = p.payload;
    const last = n.column === flow.columns.length - 1;
    const picked = pick?.column === n.column && pick?.name === n.name;
    const clickable = !isOther(n);
    return (
      <g style={{cursor: clickable ? 'pointer' : 'default'}}
        onClick={() => clickable && onPick(picked ? null : {column: n.column, name: n.name})}>
        <rect x={p.x} y={p.y} width={p.width} height={Math.max(p.height, 2)} fill={colorOf(n)}
          stroke={picked ? 'var(--color-text-primary, currentColor)' : 'none'} strokeWidth={2} rx={2} />
        <text x={last ? p.x - 6 : p.x + p.width + 6} y={p.y + p.height / 2} dy="0.35em"
          textAnchor={last ? 'end' : 'start'} fontSize={12} fill="var(--color-text-secondary)"
          fontStyle={isOther(n) ? 'italic' : undefined}>
          {short(n.name)} · {fmt(p.payload.value)}
        </text>
      </g>
    );
  };

  const Link = (p: any) => {
    const src: FlowNode = p.payload.source, dst: FlowNode = p.payload.target;
    const kind = dst.kind ?? src.kind;
    return (
      <path d={`M${p.sourceX},${p.sourceY} C${p.sourceControlX},${p.sourceY} ${p.targetControlX},${p.targetY} ${p.targetX},${p.targetY}`}
        fill="none" stroke={kind ? KIND_COLOR[kind] : LINK_COLOR} strokeOpacity={kind ? 0.45 : 0.6}
        strokeWidth={Math.max(p.linkWidth, 1)} />
    );
  };

  return (
    <VStack gap={2}>
      <Heading level={4} accessibilityLevel={3}>Traffic flow</Heading>
      <HStack gap={3} wrap="wrap" vAlign="center">
        {flow.columns.map((c, i) => <Text key={c} type="supporting" color="secondary">{i + 1}. {c}</Text>)}
        <Text type="supporting" color="secondary">· all {fmt(flow.total)} logs · red = let through, orange = sinkholed, green = blocked</Text>
      </HStack>
      <ResponsiveContainer width="100%" height={height}>
        <Sankey data={data} node={Node} link={Link} nodeWidth={10} nodePadding={14} iterations={32}
          margin={{top: 8, right: 8, bottom: 8, left: 8}} sort={false} style={{outline: 'none'}}>
          <Tooltip formatter={(v: number) => [fmt(v), 'logs']} />
        </Sankey>
      </ResponsiveContainer>
      {pick && (
        <HStack gap={2} vAlign="center">
          <Text type="supporting" color="secondary">Evidence filtered by</Text>
          <Token size="sm" label={`${flow.columns[pick.column]}: ${pick.name}`} onRemove={() => onPick(null)} />
        </HStack>
      )}
    </VStack>
  );
}
