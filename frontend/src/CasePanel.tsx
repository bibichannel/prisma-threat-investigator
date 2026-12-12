import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Badge} from '@astryxdesign/core/Badge';
import {Token} from '@astryxdesign/core/Token';
import {Link} from '@astryxdesign/core/Link';
import {Banner} from '@astryxdesign/core/Banner';
import {Spinner} from '@astryxdesign/core/Spinner';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {ResponsiveContainer, BarChart, Bar, Tooltip, XAxis} from 'recharts';
import {api, day, fmt, type CaseDetail} from './api';
import {ScorePill, TierBadge, TIER} from './ui';

const EVIDENCE_COLS: [string, string, number | 'flex'][] = [
  ['time_generated', 'Time', 190], ['source_address', 'Source', 130], ['destination_address', 'Destination', 130],
  ['destination_port', 'Port', 60], ['file_name', 'File / domain', 'flex'], ['url_domain', 'URL', 'flex'],
  ['action', 'Action', 90], ['severity', 'Severity', 100], ['rule', 'Rule', 'flex'], ['application', 'App', 110],
];
const LOOKUP: Record<string, (v: string) => [string, string][]> = {
  domain: v => [['VirusTotal', `https://www.virustotal.com/gui/domain/${v}`], ['urlscan', `https://urlscan.io/search/#${v}`],
    ['Talos', `https://talosintelligence.com/reputation_center/lookup?search=${v}`], ['PAN URL', `https://urlfiltering.paloaltonetworks.com/query/?url=${v}`]],
  ip: v => [['VirusTotal', `https://www.virustotal.com/gui/ip-address/${v}`], ['AbuseIPDB', `https://www.abuseipdb.com/check/${v}`],
    ['GreyNoise', `https://viz.greynoise.io/ip/${v}`], ['Shodan', `https://www.shodan.io/host/${v}`]],
  hash: v => [['VirusTotal', `https://www.virustotal.com/gui/file/${v}`], ['MalwareBazaar', `https://bazaar.abuse.ch/browse.php?search=sha256%3A${v}`]],
};

export function CasePanel({id}: {id: string}) {
  const [c, setC] = useState<CaseDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<Record<number, boolean>>({});
  useEffect(() => {
    setC(null); setErr(null);
    api.caseDetail(id).then(setC).catch(e => setErr(String(e.message ?? e)));
  }, [id]);
  if (err) return <Banner status="error" title="Could not load the case" description={err} />;
  if (!c) return <Spinner />;

  const cols = EVIDENCE_COLS.filter(([k]) => c.evidence.some(e => e[k])).map(([key, header, w]) => ({
    key, header, width: w === 'flex' ? proportional(1) : pixel(w),
  }));
  const rows = c.evidence.map((e, i) => ({id: String(i), ...e}));
  const timeline = Object.entries(c.timeline).map(([d, v]) => ({d, v}));
  return (
    <VStack gap={5}>
      <VStack gap={2}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Text type="supporting" color="secondary">{c.id} · {c.tenant}</Text>
          <TierBadge tier={c.tier} />
          <Text type="supporting" color="secondary">Risk score</Text>
          <ScorePill score={c.score} />
          {c.inbound && <Badge variant="purple" label="Inbound" />}
        </HStack>
        <Heading level={3} accessibilityLevel={2}>{c.threat}</Heading>
        <Text color="secondary">{c.entity} · {fmt(c.log_count)} logs over {c.days} days · {day(c.first_ts)} → {day(c.last_ts)}</Text>
      </VStack>
      <Banner status={c.tier === 'P1' ? 'error' : c.tier === 'P2' ? 'warning' : 'info'} collapsible={false}
        title={`Why ${TIER[c.tier].label}`} description={c.reason} />
      <MetadataList columns="single">
        <MetadataListItem label="Category">{c.category}</MetadataListItem>
        <MetadataListItem label="Highest severity">{c.top_severity}</MetadataListItem>
        <MetadataListItem label="Action">{c.actions.join(', ')}</MetadataListItem>
        <MetadataListItem label="MITRE ATT&CK">{c.mitre ? `${c.mitre} ${c.mitre_name}` : '—'}</MetadataListItem>
      </MetadataList>
      {timeline.length > 0 && (
        <VStack gap={2}>
          <Heading level={4} accessibilityLevel={3}>Daily activity</Heading>
          <ResponsiveContainer width="100%" height={70}>
            <BarChart data={timeline} margin={{top: 2, right: 0, left: 0, bottom: 0}}>
              <XAxis dataKey="d" hide />
              <Tooltip formatter={(v: number) => [fmt(v), 'log']} />
              <Bar dataKey="v" fill="var(--color-data-categorical-blue)" radius={[2, 2, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </VStack>
      )}
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={3}>IOC</Heading>
        {c.iocs.length === 0 && <Text color="secondary">No public IOCs in the evidence.</Text>}
        {c.iocs.slice(0, 12).map(i => (
          <HStack key={i.value} gap={2} vAlign="center" wrap="wrap">
            <Token size="sm" label={`${i.type}: ${i.value}`} />
            {LOOKUP[i.type](i.value).map(([name, href]) => (
              <Link key={name} href={href} isExternalLink>{name}</Link>
            ))}
          </HStack>
        ))}
        <Text type="supporting" color="secondary">Automatic enrichment (VirusTotal, AbuseIPDB, OTX…) arrives in step 3. For now, use the quick links to look up manually.</Text>
      </VStack>
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={3}>Suggested playbook</Heading>
        {c.playbook.map((s, i) => (
          <CheckboxInput key={i} label={s} value={!!done[i]} onChange={v => setDone({...done, [i]: v})} />
        ))}
      </VStack>
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={3}>Evidence (latest {fmt(c.evidence.length)} logs)</Heading>
        <Table data={rows as any} columns={cols as any} idKey="id" density="compact" textOverflow="truncate" />
      </VStack>
    </VStack>
  );
}
