import {useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Banner} from '@astryxdesign/core/Banner';
import {Link} from '@astryxdesign/core/Link';
import {Token} from '@astryxdesign/core/Token';
import {Selector} from '@astryxdesign/core/Selector';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {TabList, Tab} from '@astryxdesign/core/TabList';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {api, day, fmt, type Packet} from './api';
import {LOOKUP} from './lookup';

const endpoint = (ip?: string, port?: number) => (ip ? (port != null ? `${ip}:${port}` : ip) : '—');
const label = (p: Packet, i: number) =>
  p.ip ? `#${i + 1} · ${day(p.captured_at ?? p.time)} · ${endpoint(p.ip.src, p.transport?.src_port)} → ${endpoint(p.ip.dst, p.transport?.dst_port)}`
    : `#${i + 1} · ${day(p.time)} · unreadable`;

/** Decoded packet captures of a case: layers, payload as text/hex, indicators, and a .pcap download. */
export function Packets({caseId, packets}: {caseId: string; packets: Packet[]}) {
  const [index, setIndex] = useState(0);
  const [view, setView] = useState('text');
  const options = packets.map(label);
  const p = packets[Math.min(index, packets.length - 1)];
  return (
    <VStack gap={3}>
      <HStack hAlign="between" vAlign="center" wrap="wrap" gap={2}>
        <Heading level={4} accessibilityLevel={3}>Packet captures ({fmt(packets.length)})</Heading>
        <Link href={api.pcapUrl(caseId)}>Download .pcap for Wireshark</Link>
      </HStack>
      {packets.length > 1 && (
        <Selector label="Packet" isLabelHidden value={options[index]} options={options}
          onChange={v => setIndex(Math.max(0, options.indexOf(v ?? '')))} width="100%" />
      )}
      {p.error ? <Banner status="warning" title="Could not decode this packet" description={p.error} /> : (
        <VStack gap={3}>
          <MetadataList columns={2}>
            <MetadataListItem label="Source">{endpoint(p.ip?.src, p.transport?.src_port)}</MetadataListItem>
            <MetadataListItem label="Destination">{endpoint(p.ip?.dst, p.transport?.dst_port)}</MetadataListItem>
            <MetadataListItem label="Protocol">{`IPv${p.ip?.version} / ${p.transport?.protocol}`}</MetadataListItem>
            <MetadataListItem label="TCP flags">{p.transport?.flags?.join(' ') || '—'}</MetadataListItem>
            <MetadataListItem label="TTL">{String(p.ip?.ttl ?? '—')}</MetadataListItem>
            <MetadataListItem label="Payload">{`${fmt(p.payload_length ?? 0)} bytes`}</MetadataListItem>
            {p.http && <MetadataListItem label="HTTP request">{`${p.http.method} ${p.http.path}`}</MetadataListItem>}
            {p.http?.host && <MetadataListItem label="Host">{p.http.host}</MetadataListItem>}
            {p.http?.user_agent && <MetadataListItem label="User-Agent">{p.http.user_agent}</MetadataListItem>}
          </MetadataList>
          {(p.iocs?.length ?? 0) > 0 && (
            <VStack gap={2}>
              <Text weight="semibold">Found in payload</Text>
              {p.iocs!.map(i => (
                <HStack key={`${i.type}:${i.value}`} gap={2} vAlign="center" wrap="wrap">
                  <Token size="sm" label={`${i.type}: ${i.value}`} />
                  {(LOOKUP[i.type]?.(i.value) ?? []).map(([name, href]) => <Link key={name} href={href} isExternalLink>{name}</Link>)}
                </HStack>
              ))}
            </VStack>
          )}
          <TabList value={view} onChange={setView} size="sm" hasDivider>
            <Tab value="text" label="Payload as text" />
            <Tab value="hex" label="Hex" />
          </TabList>
          <CodeBlock code={(view === 'text' ? p.payload_text : p.payload_hex) || '(empty payload)'} size="sm"
            isWrapped maxHeight={280} width="100%" hasLanguageLabel={false} />
        </VStack>
      )}
    </VStack>
  );
}
