import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Badge} from '@astryxdesign/core/Badge';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {TextArea} from '@astryxdesign/core/TextArea';
import {TextInput} from '@astryxdesign/core/TextInput';
import {List, ListItem} from '@astryxdesign/core/List';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {api, day, fmt, type Case, type Gap, type Report} from './api';
import {PageHeader, StatusBadge, TierBadge} from './ui';

const GAP_BADGE: Record<Gap['severity'], 'error' | 'warning' | 'neutral'> = {High: 'error', Medium: 'warning', Low: 'neutral'};

export function Reports({tenant}: {tenant: string}) {
  const [list, setList] = useState<Report[] | null>(null);
  const [months, setMonths] = useState<string[]>([]);
  const [month, setMonth] = useState<string | null>(null);
  const [editing, setEditing] = useState<Report | null>(null);
  const [sites, setSites] = useState<string[]>([]);
  const [site, setSite] = useState<string>('');
  const [err, setErr] = useState<string | null>(null);
  const reload = () => api.reports(tenant).then(setList).catch(e => setErr(String(e.message ?? e)));
  useEffect(() => {
    reload();
    api.overview(tenant).then(o => { const ms = o.months.map(m => m.month).reverse(); setMonths(ms); setMonth(ms[0] ?? null); });
  }, [tenant]);
  useEffect(() => {
    if (!month) return;
    const [y, m] = month.split('-').map(Number);
    const last = new Date(Date.UTC(y, m, 0)).getUTCDate();
    api.locations(tenant, `${month}-01`, `${month}-${String(last).padStart(2, '0')}`)
      .then(rows => { setSites(rows.map(r => r.location)); setSite(''); }).catch(() => setSites([]));
  }, [tenant, month]);
  const create = () => month && api.newReport(tenant, month, site || null).then(r => { setEditing(r); reload(); }).catch(e => setErr(String(e.message ?? e)));

  if (editing) return <Editor report={editing} onClose={() => { setEditing(null); reload(); }} />;
  return (
    <VStack gap={5}>
      <PageHeader title="Reports" sub={`Monthly customer report for ${tenant}: English PDF (executive page + appendix) and Excel.`} />
      {err && <Banner status="error" title="Something went wrong" description={err} />}
      <Card>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <Selector label="Month" value={month} onChange={setMonth} options={months} width={160} />
          <Selector label="Prisma Access location" value={site} onChange={v => setSite(v ?? '')} width={220}
            options={[{value: '', label: 'All locations'}, ...sites.map(s => ({value: s, label: s}))]} />
          <Button variant="primary" label="New report draft" isDisabled={!month} onClick={create} />
          <Text type="supporting" color="secondary">The draft preselects P1 and P2 cases (not false positives or accepted risks) and every policy gap of the month; you choose what goes in. Pick a location for a site report.</Text>
        </HStack>
      </Card>
      {!list ? <Spinner /> : list.length === 0 ? <EmptyState title="No report yet" isCompact /> : (
        <List hasDividers>
          {list.map(r => (
            <ListItem key={r.id} label={r.title} onClick={() => setEditing(r)}
              description={`${r.date_from} → ${r.date_to}${r.location ? ` · ${r.location}` : ''} · ${r.case_ids.length} cases · ${r.gap_ids.length} gaps · edited ${day(r.updated_at)}`} />
          ))}
        </List>
      )}
    </VStack>
  );
}

function Editor({report, onClose}: {report: Report; onClose: () => void}) {
  const [r, setR] = useState(report);
  const [points, setPoints] = useState(report.key_points.join('\n'));
  const [cases, setCases] = useState<Case[] | null>(null);
  const [gaps, setGaps] = useState<Gap[] | null>(null);
  const [msg, setMsg] = useState<{ok: boolean; text: string} | null>(null);
  const [dirty, setDirty] = useState(false);
  useEffect(() => {
    api.cases(r.tenant, r.date_from, r.date_to, r.location ?? undefined).then(cs => setCases(cs.filter(c => c.tier !== 'P3' || r.case_ids.includes(c.id))));
    api.gaps(r.tenant, r.date_from, r.date_to, r.location ?? undefined).then(setGaps);
  }, [r.id]);
  const edit = (changes: Partial<Report>) => { setR({...r, ...changes}); setDirty(true); };
  const toggle = (key: 'case_ids' | 'gap_ids', id: string, on: boolean) =>
    edit({[key]: on ? [...r[key], id] : r[key].filter(x => x !== id)} as Partial<Report>);
  const save = async () => {
    const saved = await api.saveReport(r.id, {title: r.title, narrative: r.narrative, case_ids: r.case_ids, gap_ids: r.gap_ids,
      key_points: points.split('\n').map(p => p.trim()).filter(Boolean)});
    setR(saved); setDirty(false); setMsg({ok: true, text: 'Draft saved'});
    return saved;
  };
  const download = (kind: 'pdf' | 'xlsx', anon = false) => save().then(s => { window.location.href = api.reportUrl(s.id, kind, anon); })
    .catch(e => setMsg({ok: false, text: String(e.message ?? e)}));

  return (
    <VStack gap={5}>
      <PageHeader title="Edit report" sub={`${r.tenant} · ${r.date_from} → ${r.date_to}`}
        end={<HStack gap={2}>
          <Button variant="ghost" label="Back" onClick={onClose} />
          <Button label={dirty ? 'Save draft' : 'Saved'} isDisabled={!dirty} onClick={() => save().catch(e => setMsg({ok: false, text: String(e.message ?? e)}))} />
          <Button label="Download Excel" onClick={() => download('xlsx')} />
          <Button variant="primary" label="Download PDF" onClick={() => download('pdf')} />
        </HStack>} />
      {msg && <Banner status={msg.ok ? 'success' : 'error'} title={msg.text} />}
      <Card>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Text weight="semibold">Sharing outside the team?</Text>
          <Button size="sm" label="Anonymised PDF" onClick={() => download('pdf', true)} />
          <Button size="sm" label="Anonymised Excel" onClick={() => download('xlsx', true)} />
          <Button size="sm" variant="ghost" label="Anonymised raw logs (CSV)" onClick={() => { window.location.href = api.logsExportUrl(r.tenant, r.date_from, r.date_to); }} />
          <Text type="supporting" color="secondary">User names, internal and customer IPs, internal host names, rule and tenant names become stable aliases; public indicators stay.</Text>
        </HStack>
      </Card>
      <Card>
        <VStack gap={3}>
          <TextInput label="Title" value={r.title} onChange={v => edit({title: v})} />
          <TextArea label="Key findings" description="One per line; shown as bullets on the executive page (3–5 work best)."
            value={points} onChange={v => { setPoints(v); setDirty(true); }} rows={6} />
          <TextArea label="Assessment (optional)" description="Your own words for the customer, shown under the key findings."
            value={r.narrative} onChange={v => edit({narrative: v})} rows={5} />
        </VStack>
      </Card>
      <Card>
        <VStack gap={2}>
          <Heading level={4} accessibilityLevel={2}>Cases in the report ({r.case_ids.length})</Heading>
          <Text type="supporting" color="secondary">P1 and P2 cases active this month. The five highest go on the executive page; all selected cases are in the appendix and the Excel file.</Text>
          {!cases ? <Spinner /> : cases.length === 0 ? <Text color="secondary">No P1/P2 case this month.</Text> : cases.map(c => (
            <HStack key={c.id} gap={2} vAlign="center" wrap="wrap">
              <CheckboxInput label={`${c.id} · ${c.entity} · ${c.threat}`} value={r.case_ids.includes(c.id)} onChange={v => toggle('case_ids', c.id, v)} />
              <TierBadge tier={c.tier} /><StatusBadge status={c.status} />
              <Text type="supporting" color="secondary">{fmt(c.log_count)} logs</Text>
            </HStack>
          ))}
        </VStack>
      </Card>
      <Card>
        <VStack gap={2}>
          <Heading level={4} accessibilityLevel={2}>Policy changes in the report ({r.gap_ids.length})</Heading>
          {!gaps ? <Spinner /> : gaps.length === 0 ? <Text color="secondary">No policy gap this month.</Text> : gaps.map(g => (
            <HStack key={g.id} gap={2} vAlign="center" wrap="wrap">
              <CheckboxInput label={`${g.id} · ${g.title}`} value={r.gap_ids.includes(g.id)} onChange={v => toggle('gap_ids', g.id, v)} />
              <Badge variant={GAP_BADGE[g.severity]} label={g.severity} />
            </HStack>
          ))}
        </VStack>
      </Card>
    </VStack>
  );
}
