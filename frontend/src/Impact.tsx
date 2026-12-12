import {useMemo, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Grid} from '@astryxdesign/core/Grid';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Badge} from '@astryxdesign/core/Badge';
import {Link} from '@astryxdesign/core/Link';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {TabList, Tab} from '@astryxdesign/core/TabList';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip} from 'recharts';
import {fmt, type Impact as ImpactData, type IocType, type SpecialIoc} from './api';
import {LOOKUP} from './lookup';
import {Stat, TierBadge} from './ui';

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
const ALLOWED = new Set(['alert', 'allow']);
const IOC_TABS: [IocType, string][] = [['domain', 'Domains'], ['ip', 'External IPs'], ['url', 'URLs'], ['hash', 'File hashes'], ['command', 'Commands']];
const SOURCE: Record<string, string> = {dns: 'DNS query', url: 'URL', file: 'File', traffic: 'Traffic', packet: 'Packet payload'};
const axis = {fontSize: 12, fill: 'var(--color-text-secondary)'};

/** Impact of threats on the environment: KPIs, special indicators, inbound targets, severity × action, MITRE. */
export function Impact({data}: {data: ImpactData}) {
  return (
    <VStack gap={5}>
      <Grid columns={{minWidth: 200, max: 4, repeat: 'fit'}} gap={4}>
        <Stat label="Likely compromised hosts" value={fmt(data.compromised_hosts)} hint="Users/hosts with a P1 case, incl. assets hit by allowed inbound attacks" />
        <Stat label="High/Critical allowed" value={fmt(data.high_allowed)} hint="Logs that reached the target (action alert/allow)" />
        <Stat label="High/Critical blocked" value={fmt(data.high_blocked)} hint="Logs stopped by the firewall" />
        <Stat label="Assets attacked from the internet" value={fmt(data.inbound_target_count)} hint={`by ${fmt(data.inbound_source_count)} distinct source IPs`} />
      </Grid>
      <SpecialIocs iocs={data.special_iocs} />
      <Grid columns={{minWidth: 420, max: 2, repeat: 'fit'}} gap={4}>
        <InboundTargets rows={data.inbound_targets} />
        <SeverityAction cells={data.severity_action} />
      </Grid>
      <Mitre rows={data.mitre} />
    </VStack>
  );
}

function SpecialIocs({iocs}: {iocs: SpecialIoc[]}) {
  const [type, setType] = useState<string>('domain');
  const counts = useMemo(() => Object.fromEntries(IOC_TABS.map(([t]) => [t, iocs.filter(i => i.type === t).length])), [iocs]);
  const rows = iocs.filter(i => i.type === type).map(i => ({id: `${i.type}:${i.value}`, ...i}));
  return (
    <Card>
      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>Special IOCs</Heading>
          <Text type="supporting" color="secondary">From P1/P2 cases and from decoded packet payloads of any case (Proxy/VPN and noise excluded), worst first.</Text>
        </VStack>
        <TabList value={type} onChange={setType} size="sm" hasDivider>
          {IOC_TABS.map(([t, name]) => <Tab key={t} value={t} label={name} endContent={<Text type="supporting" color="secondary">{counts[t]}</Text>} />)}
        </TabList>
        <Table density="compact" idKey="id" data={rows as any} textOverflow="truncate"
          emptyState={<EmptyState title="None found" isCompact />} columns={[
            {key: 'value', header: 'Indicator', width: proportional(1)},
            {key: 'tier', header: 'Tier', width: pixel(70), renderCell: (r: SpecialIoc) => <TierBadge tier={r.tier} />},
            {key: 'hosts', header: 'Hosts', align: 'end', width: pixel(70), renderCell: (r: SpecialIoc) => fmt(r.hosts)},
            {key: 'logs', header: 'Logs', align: 'end', width: pixel(80), renderCell: (r: SpecialIoc) => fmt(r.logs)},
            {key: 'source', header: 'Seen in', width: pixel(120), renderCell: (r: SpecialIoc) => SOURCE[r.source] ?? r.source},
            {key: 'look', header: 'Look up', width: pixel(190), renderCell: (r: SpecialIoc) => (
              <HStack gap={2}>{(LOOKUP[r.type]?.(r.value) ?? []).slice(0, 2).map(([n, href]) => <Link key={n} href={href} isExternalLink>{n}</Link>)}</HStack>
            )},
          ] as any} />
      </VStack>
    </Card>
  );
}

function InboundTargets({rows}: {rows: ImpactData['inbound_targets']}) {
  return (
    <Card>
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={2}>Inbound attacks by target</Heading>
        <Table density="compact" idKey="target" data={rows as any} textOverflow="truncate"
          emptyState={<EmptyState title="No inbound attacks" isCompact />} columns={[
            {key: 'target', header: 'Target', width: pixel(130)},
            {key: 'attackers', header: 'Sources', align: 'end', width: pixel(80), renderCell: (r: any) => fmt(r.attackers)},
            {key: 'logs', header: 'Logs', align: 'end', width: pixel(70), renderCell: (r: any) => fmt(r.logs)},
            {key: 'allowed', header: 'Allowed', width: pixel(90), renderCell: (r: any) => r.allowed ? <Badge variant="error" label={fmt(r.allowed)} /> : <Text color="secondary">0</Text>},
            {key: 'top_threat', header: 'Most seen threat', width: proportional(1)},
          ] as any} />
      </VStack>
    </Card>
  );
}

export function SeverityAction({cells}: {cells: ImpactData['severity_action']}) {
  const actions = useMemo(() => {
    const total: Record<string, number> = {};
    cells.forEach(c => { total[c.action] = (total[c.action] ?? 0) + c.logs; });
    return Object.keys(total).sort((a, b) => total[b] - total[a]);
  }, [cells]);
  const value = (s: string, a: string) => cells.find(c => c.severity === s && c.action === a)?.logs ?? 0;
  const max = Math.max(1, ...cells.map(c => c.logs));
  // Sequential, one hue; log scale so small but serious counts stay visible.
  const shade = (n: number) => n ? `color-mix(in oklab, var(--color-data-categorical-blue) ${Math.round(8 + 47 * Math.log10(n + 1) / Math.log10(max + 1))}%, transparent)` : 'transparent';
  const cell = {padding: '6px 8px', textAlign: 'end' as const, fontVariantNumeric: 'tabular-nums', borderRadius: 4};
  return (
    <Card>
      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>Severity × action</Heading>
          <Text type="supporting" color="secondary">Logs per cell; darker means more. Columns marked “allowed” reached the target.</Text>
        </VStack>
        <div style={{overflowX: 'auto'}}>
          <table style={{borderCollapse: 'separate', borderSpacing: 2, width: '100%', fontSize: 13}}>
            <thead>
              <tr>
                <th />
                {actions.map(a => (
                  <th key={a} style={{...cell, fontWeight: 500}}>
                    <VStack gap={1} hAlign="end"><Text type="supporting">{a}</Text>{ALLOWED.has(a) && <Badge variant="error" label="allowed" />}</VStack>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {SEVERITIES.filter(s => cells.some(c => c.severity === s)).map(s => (
                <tr key={s}>
                  <th style={{...cell, textAlign: 'start', fontWeight: 500}}><Text type="supporting">{s}</Text></th>
                  {actions.map(a => {
                    const n = value(s, a);
                    return <td key={a} title={`${s} · ${a}: ${fmt(n)} logs`} style={{...cell, background: shade(n)}}>
                      <Text type="supporting" color={n ? 'primary' : 'secondary'}>{n ? fmt(n) : '·'}</Text>
                    </td>;
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </VStack>
    </Card>
  );
}

export function Mitre({rows}: {rows: ImpactData['mitre']}) {
  const data = rows.slice(0, 10).map(r => ({...r, label: `${r.technique} ${r.name}`}));
  if (!data.length) return null;
  return (
    <Card>
      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={4} accessibilityLevel={2}>MITRE ATT&CK techniques</Heading>
          <Text type="supporting" color="secondary">Number of cases per technique (log count in the tooltip).</Text>
        </VStack>
        <ResponsiveContainer width="100%" height={Math.max(120, data.length * 30)}>
          <BarChart data={data} layout="vertical" margin={{top: 0, right: 16, left: 0, bottom: 0}}>
            <XAxis type="number" tick={axis} axisLine={false} tickLine={false} tickFormatter={fmt} />
            <YAxis type="category" dataKey="label" tick={axis} axisLine={false} tickLine={false} width={300} />
            <Tooltip cursor={{fill: 'var(--color-background-muted)'}}
              formatter={(v: number, _n, p: any) => [`${fmt(v)} cases · ${fmt(p.payload.logs)} logs`, p.payload.technique]} />
            <Bar dataKey="cases" fill="var(--color-data-categorical-blue)" radius={[0, 4, 4, 0]} barSize={16} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </VStack>
    </Card>
  );
}
