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
import {api, day, type FindingReview, type Gap, type Report, type ReportEdits} from './api';
import {FindingsReview} from './Findings';
import {PageHeader} from './ui';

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
      <PageHeader title="Reports" help="insights-reports/reports" sub={`Monthly customer report for ${tenant}: a two-page Word overview (edit it freely before sending) and an Excel workbook with the detail.`} />
      {err && <Banner status="error" title="Something went wrong" description={err} />}
      <Card>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <Selector label="Month" value={month} onChange={setMonth} options={months} width={160} />
          <Selector label="Prisma Access location" value={site} onChange={v => setSite(v ?? '')} width={220}
            options={[{value: '', label: 'All locations'}, ...sites.map(s => ({value: s, label: s}))]} />
          <Button variant="primary" label="New report draft" isDisabled={!month} onClick={create} />
          <Text type="supporting" color="secondary">The tool groups every P1 and P2 case of the month, and P3 cases with High or Critical threats, into findings; you review those, not single cases. Pick a location for a site report.</Text>
        </HStack>
      </Card>
      {!list ? <Spinner /> : list.length === 0 ? <EmptyState title="No report yet" isCompact /> : (
        <List hasDividers>
          {list.map(r => (
            <ListItem key={r.id} label={r.title} onClick={() => setEditing(r)}
              description={`${r.date_from} → ${r.date_to}${r.location ? ` · ${r.location}` : ''} · ${r.gap_ids.length} policy changes · edited ${day(r.updated_at)}`} />
          ))}
        </List>
      )}
    </VStack>
  );
}

function Editor({report, onClose}: {report: Report; onClose: () => void}) {
  const [r, setR] = useState(report);
  const [review, setReview] = useState<FindingReview | null>(null);
  const [gaps, setGaps] = useState<Gap[] | null>(null);
  const [msg, setMsg] = useState<{ok: boolean; text: string} | null>(null);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const fail = (e: any) => setMsg({ok: false, text: String(e.message ?? e)});
  const reload = () => api.reportFindings(r.id).then(setReview).catch(fail);
  useEffect(() => {
    reload();
    api.gaps(r.tenant, r.date_from, r.date_to, r.location ?? undefined).then(setGaps).catch(fail);
  }, [r.id]);
  const edit = (changes: Partial<Report>) => { setR({...r, ...changes}); setDirty(true); };
  // Findings and policy changes shape each other (numbers, actions), so they are saved and worked out again at once.
  const saveNow = async (changes: {edits?: ReportEdits; gap_ids?: string[]}) => {
    setBusy(true); setMsg(null);
    try {
      const saved = await api.saveReport(r.id, changes);
      setR(cur => ({...cur, edits: saved.edits, gap_ids: saved.gap_ids}));
      setReview(await api.reportFindings(r.id));
    } catch (e) { fail(e); } finally { setBusy(false); }
  };
  const save = async () => {
    const saved = await api.saveReport(r.id, {title: r.title, narrative: r.narrative});
    setDirty(false); setMsg({ok: true, text: 'Draft saved'});
    return saved;
  };
  const download = (kind: 'docx' | 'xlsx', anon = false) => save().then(s => { window.location.href = api.reportUrl(s.id, kind, anon); })
    .catch(fail);

  return (
    <VStack gap={5}>
      <PageHeader title="Review report" sub={`${r.tenant} · ${r.date_from} → ${r.date_to}`}
        end={<HStack gap={2}>
          <Button variant="ghost" label="Back" onClick={onClose} />
          <Button label={dirty ? 'Save draft' : 'Saved'} isDisabled={!dirty} onClick={() => save().catch(fail)} />
          <Button label="Download Excel" onClick={() => download('xlsx')} />
          <Button variant="primary" label="Download Word" onClick={() => download('docx')} />
        </HStack>} />
      {msg && <Banner status={msg.ok ? 'success' : 'error'} title={msg.text} />}
      {!review ? <Spinner label="Grouping the cases into findings" />
        : <FindingsReview review={review} edits={r.edits} isBusy={busy} onEdit={edits => saveNow({edits})} onCaseChanged={reload} />}
      <Card>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Text weight="semibold">Sharing outside the team?</Text>
          <Button size="sm" label="Anonymised Word" onClick={() => download('docx', true)} />
          <Button size="sm" label="Anonymised Excel" onClick={() => download('xlsx', true)} />
          <Text type="supporting" color="secondary">User names, internal and customer IPs, internal host and site names, rule and tenant names become stable aliases; public indicators stay.</Text>
        </HStack>
      </Card>
      <Card>
        <VStack gap={3}>
          <TextInput label="Title" value={r.title} onChange={v => edit({title: v})} />
          <TextArea label="Your own words (optional)" description="Shown on page 1 of the Word report, under the summary."
            value={r.narrative} onChange={v => edit({narrative: v})} rows={5} />
        </VStack>
      </Card>
      <Card>
        <VStack gap={2}>
          <Heading level={4} accessibilityLevel={2}>Policy changes in the report ({r.gap_ids.length})</Heading>
          <Text type="supporting" color="secondary">A change you untick leaves both files, with its action; its cases stay in the report.</Text>
          {!gaps ? <Spinner /> : gaps.length === 0 ? <Text color="secondary">No policy gap this month.</Text> : gaps.map(g => (
            <HStack key={g.id} gap={2} vAlign="center" wrap="wrap">
              <CheckboxInput label={`${g.id} · ${g.title}`} value={r.gap_ids.includes(g.id)} isDisabled={busy}
                onChange={v => saveNow({gap_ids: v ? [...r.gap_ids, g.id] : r.gap_ids.filter(x => x !== g.id)})} />
              <Badge variant={GAP_BADGE[g.severity]} label={g.severity} />
            </HStack>
          ))}
        </VStack>
      </Card>
    </VStack>
  );
}
