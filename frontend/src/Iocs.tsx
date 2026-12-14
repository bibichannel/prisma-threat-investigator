import {useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Badge} from '@astryxdesign/core/Badge';
import {Token} from '@astryxdesign/core/Token';
import {Link} from '@astryxdesign/core/Link';
import {Button} from '@astryxdesign/core/Button';
import {Banner} from '@astryxdesign/core/Banner';
import {Collapsible} from '@astryxdesign/core/Collapsible';
import {api, day, type CaseDetail, type Ioc, type Verdict} from './api';
import {LOOKUP} from './lookup';

const VERDICT: Record<Verdict, {label: string; badge: 'error' | 'warning' | 'success' | 'neutral'}> = {
  malicious: {label: 'Malicious', badge: 'error'},
  suspicious: {label: 'Suspicious', badge: 'warning'},
  harmless: {label: 'Harmless', badge: 'success'},
  unknown: {label: 'No verdict', badge: 'neutral'},
};
const RANK: Record<string, number> = {malicious: 0, suspicious: 1, unknown: 2, harmless: 3};
const SHOWN = 15;

export function VerdictBadge({ioc}: {ioc: Ioc}) {
  if (ioc.shareable === false) return <Badge variant="neutral" label="Internal · not sent" />;
  if (!ioc.enrichment) return <Badge variant="neutral" label="Not checked" />;
  const v = VERDICT[ioc.enrichment.verdict];
  return <Badge variant={v.badge} label={v.label} />;
}

function IocRow({ioc}: {ioc: Ioc}) {
  const e = ioc.enrichment;
  const head = (
    <HStack gap={2} vAlign="center" wrap="wrap">
      <Token size="sm" label={`${ioc.type}: ${ioc.value}`} />
      <VerdictBadge ioc={ioc} />
      {ioc.subdomains && <Text type="supporting" color="secondary">
        {ioc.subdomains} subdomains{ioc.examples?.length ? `, e.g. ${ioc.examples.slice(0, 3).join(', ')}` : ''}</Text>}
      {ioc.logs && <Text type="supporting" color="secondary">{ioc.logs.toLocaleString()} log{ioc.logs === 1 ? '' : 's'}</Text>}
      {e && e.flagged_by.length > 0 && <Text type="supporting" color="secondary">flagged by {e.flagged_by.join(', ')}</Text>}
      {(LOOKUP[ioc.type]?.(ioc.value) ?? []).map(([name, href]) => <Link key={name} href={href} isExternalLink>{name}</Link>)}
    </HStack>
  );
  if (!e) return head;
  return (
    <Collapsible defaultIsOpen={e.verdict === 'malicious'} trigger={head}>
      <VStack gap={1} paddingInlineStart={4}>
        {e.sources.map(s => (
          <HStack key={s.source} gap={2} vAlign="center" wrap="wrap">
            <Text weight="semibold" type="supporting">{s.label}</Text>
            {s.error ? <Badge variant="warning" label={s.error} />
              : s.verdict && s.verdict !== 'unknown' ? <Badge variant={VERDICT[s.verdict].badge} label={VERDICT[s.verdict].label} /> : null}
            <Text type="supporting" color="secondary">{s.summary ?? ''}</Text>
            {s.link && <Link href={s.link} isExternalLink>open</Link>}
          </HStack>
        ))}
        <Text type="supporting" color="secondary">Checked {day(e.checked_at)} UTC · cached for 7 days</Text>
      </VStack>
    </Collapsible>
  );
}

export function Iocs({c, onEnriched}: {c: CaseDetail; onEnriched: (c: CaseDetail) => void}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const run = (force: boolean) => {
    setBusy(true); setErr(null);
    api.enrichCase(c.id, force).then(onEnriched).catch(e => setErr(String(e.message ?? e))).finally(() => setBusy(false));
  };
  const iocs = [...c.iocs].sort((a, b) =>
    (RANK[a.enrichment?.verdict ?? 'unknown'] ?? 2) - (RANK[b.enrichment?.verdict ?? 'unknown'] ?? 2));
  const enrichable = c.iocs.some(i => i.shareable);
  return (
    <VStack gap={2}>
      <HStack hAlign="between" vAlign="center" wrap="wrap" gap={2}>
        <Heading level={4} accessibilityLevel={3}>IOC</Heading>
        {enrichable && (
          <HStack gap={2}>
            <Button size="sm" label={busy ? 'Checking…' : 'Enrich now'} isDisabled={busy} onClick={() => run(false)} />
            <Button size="sm" variant="ghost" label="Refresh (ignore cache)" isDisabled={busy} onClick={() => run(true)} />
          </HStack>
        )}
      </HStack>
      {err && <Banner status="error" title="Enrichment failed" description={err} />}
      {c.iocs.length === 0 && <Text color="secondary">No public IOCs in the evidence.</Text>}
      {(all ? iocs : iocs.slice(0, SHOWN)).map(i => <IocRow key={`${i.type}:${i.value}`} ioc={i} />)}
      {iocs.length > SHOWN && !all && <Button size="sm" variant="ghost" label={`Show all ${iocs.length}`} onClick={() => setAll(true)} />}
      <Text type="supporting" color="secondary">Only public IPs, external domains, URLs and hashes are sent to the sources set up in Settings; user names never leave this machine.</Text>
    </VStack>
  );
}
