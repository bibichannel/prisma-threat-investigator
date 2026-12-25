import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Drawer} from '@astryxdesign/core/Drawer';
import {Spinner} from '@astryxdesign/core/Spinner';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Selector} from '@astryxdesign/core/Selector';
import {DateInput} from '@astryxdesign/core/DateInput';
import {List, ListItem} from '@astryxdesign/core/List';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {api, day, fmt, type SearchResult} from './api';
import {CasePanel} from './CasePanel';
import {PageHeader, ScorePill, StatusBadge, TierBadge} from './ui';

const KIND: Record<string, string> = {ip: 'IP address', domain: 'domain', hash: 'file hash', case: 'case ID', text: 'text'};
const LOG_COLS = [
  {key: 'time_generated', header: 'Time', width: pixel(170), renderCell: (r: any) => day(r.time_generated)},
  {key: 'tenant', header: 'Tenant', width: pixel(90)},
  {key: 'source_user', header: 'User', width: pixel(140)},
  {key: 'source_address', header: 'Source', width: pixel(120)},
  {key: 'destination_address', header: 'Destination', width: pixel(120)},
  {key: 'threat_name_firewall', header: 'Threat', width: proportional(1)},
  {key: 'action', header: 'Action', width: pixel(90)},
];

/** One search box for IPs, domains, hashes, case IDs and text, over cases and raw logs. */
export function Search({tenants}: {tenants: string[]}) {
  const [q, setQ] = useState('');
  const [tenant, setTenant] = useState('all');
  const [tier, setTier] = useState('all');
  const [action, setAction] = useState('');
  const [from, setFrom] = useState<string>('');
  const [to, setTo] = useState<string>('');
  const [result, setResult] = useState<SearchResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const run = async () => {
    if (!q.trim()) return;
    setBusy(true); setErr(null);
    try {
      setResult(await api.search({q: q.trim(), tenant: tenant === 'all' ? undefined : tenant, tier: tier === 'all' ? undefined : tier,
        action: action.trim() || undefined, date_from: from || undefined, date_to: to || undefined}));
    } catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  useEffect(() => { if (result) run(); }, [tenant, tier]);  // re-run when a filter changes
  return (
    <VStack gap={4}>
      <PageHeader title="Search" help="pages/search" sub="IP, domain, URL, file hash, user, threat name or case ID, across cases and raw logs (incl. packet payloads)." />
      <Card>
        <VStack gap={3}>
          <HStack gap={2} vAlign="end" wrap="wrap">
            <TextInput label="Search" isLabelHidden startIcon="search" placeholder="e.g. 203.0.113.5, evil.example, CASE-000123"
              value={q} onChange={setQ} width={420} hasClear onKeyDown={(e: any) => e.key === 'Enter' && run()} />
            <Button variant="primary" label="Search" isLoading={busy} onClick={run} />
          </HStack>
          <HStack gap={2} vAlign="end" wrap="wrap">
            <Selector label="Tenant" value={tenant} onChange={v => setTenant(v ?? 'all')} width={160}
              options={[{value: 'all', label: 'All tenants'}, ...tenants.map(t => ({value: t, label: t}))]} />
            <Selector label="Tier" value={tier} onChange={v => setTier(v ?? 'all')} width={120}
              options={[{value: 'all', label: 'All'}, {value: 'P1', label: 'P1'}, {value: 'P2', label: 'P2'}, {value: 'P3', label: 'P3'}]} />
            <TextInput label="Action" value={action} onChange={setAction} placeholder="alert, drop…" width={140} />
            <DateInput label="From" value={(from || undefined) as any} onChange={v => setFrom(v ?? '')} format="date" />
            <DateInput label="To" value={(to || undefined) as any} onChange={v => setTo(v ?? '')} format="date" />
          </HStack>
        </VStack>
      </Card>
      {err && <Banner status="error" title="Search failed" description={err} />}
      {busy && !result && <Spinner />}
      {result && (
        <VStack gap={4}>
          <Text color="secondary">Searched as {KIND[result.kind]} · {fmt(result.cases.length)} cases · {fmt(result.total_logs)} logs{result.total_logs > result.logs.length ? ` (latest ${fmt(result.logs.length)} shown)` : ''}</Text>
          {result.cases.length === 0 && result.total_logs === 0 ? <EmptyState title="Nothing found" description="Try fewer filters or another value." /> : (
            <>
              <Card>
                <VStack gap={2}>
                  <Heading level={4} accessibilityLevel={2}>Cases</Heading>
                  <List hasDividers density="compact">
                    {result.cases.map(c => (
                      <ListItem key={c.id} label={`${c.entity} · ${c.threat}`} onClick={() => setOpen(c.id)}
                        description={`${c.id} · ${c.tenant} · ${fmt(c.log_count)} log · ${day(c.first_ts)} → ${day(c.last_ts)}`}
                        startContent={<ScorePill score={c.score} />}
                        endContent={<HStack gap={1}><StatusBadge status={c.status} /><TierBadge tier={c.tier} /></HStack>} />
                    ))}
                  </List>
                </VStack>
              </Card>
              <Card>
                <VStack gap={2}>
                  <Heading level={4} accessibilityLevel={2}>Logs</Heading>
                  {result.logs.length === 0
                    ? <Text color="secondary">No raw logs match. Logs older than the retention period are deleted; their cases are kept.</Text>
                    : <Table density="compact" idKey="id" textOverflow="truncate"
                      data={result.logs.map((l, i) => ({id: String(i), ...l})) as any}
                      columns={[...LOG_COLS, {key: 'case_id', header: 'Case', width: pixel(150),
                        renderCell: (r: any) => <Button size="sm" variant="ghost" label={r.case_id} onClick={() => setOpen(r.case_id)} />}] as any} />}
                </VStack>
              </Card>
            </>
          )}
        </VStack>
      )}
      <Drawer isOpen={!!open} onOpenChange={o => !o && setOpen(null)} label="Case details" width={760} padding={6}>
        {open && <CasePanel id={open} />}
      </Drawer>
    </VStack>
  );
}
