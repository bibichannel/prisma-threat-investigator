import {useEffect, useMemo, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Spinner} from '@astryxdesign/core/Spinner';
import {List, ListItem} from '@astryxdesign/core/List';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {ResponsiveContainer, BarChart, Bar, Tooltip, XAxis} from 'recharts';
import {Button} from '@astryxdesign/core/Button';
import {Pagination} from '@astryxdesign/core/Pagination';
import {Selector} from '@astryxdesign/core/Selector';
import {TextInput} from '@astryxdesign/core/TextInput';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {ToggleButton} from '@astryxdesign/core/ToggleButton';
import {Icon} from '@astryxdesign/core/Icon';
import {XMarkIcon} from '@heroicons/react/20/solid';
import {Topology} from './Topology';
import {api, day, fmt, type CaseDetail, type Lookalike, type RelatedCase, type Status} from './api';
import {AllowlistDialog} from './Allowlist';
import {FollowUpBadges, ScorePill, STATUS, STATUS_OPTIONS, StatusBadge, TierBadge, TIER} from './ui';
import {StatusEditor} from './StatusEditor';
import {Iocs} from './Iocs';
import {ActionBadge, AiResultSection, FollowUpSection} from './FollowUp';
import {Packets} from './Packets';
import {TrafficFlow, type FlowPick} from './Flow';
import {Tab, TabList} from '@astryxdesign/core/TabList';
import {AiTab} from './Ai';

const EVIDENCE_COLS: [string, string, number | 'flex'][] = [
  ['time_generated', 'Time', 190], ['source_address', 'Source', 130], ['destination_address', 'Destination', 130],
  ['destination_port', 'Port', 60], ['file_name', 'File / domain', 'flex'], ['url_domain', 'URL', 'flex'],
  ['action', 'Action', 90], ['severity', 'Severity', 100], ['rule', 'Rule', 'flex'], ['application', 'App', 110],
];
export function CasePanel({id: start, onChanged}: {id: string; onChanged?: () => void}) {
  const [id, setId] = useState(start);  // a related case opens in the same panel
  const [c, setC] = useState<CaseDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<Record<number, boolean>>({});
  const [allowing, setAllowing] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [pick, setPick] = useState<FlowPick | null>(null);
  const [tab, setTab] = useState('case');
  const [ai, setAi] = useState<{running: boolean; count: number}>({running: false, count: 0});
  const reload = () => api.caseDetail(id).then(setC).catch(e => setErr(String(e.message ?? e)));
  useEffect(() => { setId(start); }, [start]);
  useEffect(() => {
    setC(null); setErr(null); setDone({}); setNotice(null); setPick(null);
    api.caseDetail(id).then(setC).catch(e => setErr(String(e.message ?? e)));
  }, [id]);
  if (err) return <Banner status="error" title="Could not load the case" description={err} />;
  if (!c) return <Spinner />;

  const cols = EVIDENCE_COLS.filter(([k]) => c.evidence.some(e => e[k])).map(([key, header, w]) => ({
    key, header, width: w === 'flex' ? proportional(1) : pixel(w),
  }));
  const shown = pick ? c.evidence.filter(e => e.flow?.[pick.column] === pick.name) : c.evidence;
  const rows = shown.map((e, i) => ({id: String(i), ...e, flow: undefined}));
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
          <StatusBadge status={c.status} />
          <FollowUpBadges recurring={c.recurring} newSince={c.new_since_verdict} />
          <ActionBadge action={c.followup.action} prefix="Follow-up: " />
        </HStack>
        <Heading level={3} accessibilityLevel={2}>{c.threat}</Heading>
        <Text color="secondary">{c.entity} · {fmt(c.log_count)} logs over {c.days} days · {day(c.first_ts)} → {day(c.last_ts)}</Text>
      </VStack>
      <TabList value={tab} onChange={setTab} hasDivider edge="outset">
        <Tab value="case" label="Case" />
        <Tab value="ai" label="AI investigation" endContent={ai.running ? <Badge variant="info" label="Running" />
          : ai.count ? <Badge variant="neutral" label={String(ai.count)} /> : undefined} />
      </TabList>
      <div style={{display: tab === 'ai' ? 'block' : 'none'}}>
        <AiTab c={c} onRunning={(running, count) => setAi({running, count})} onCaseChanged={() => { reload(); onChanged?.(); }} />
      </div>
      <div style={{display: tab === 'ai' ? 'none' : 'contents'}}>
      <Banner status={c.tier === 'P1' ? 'error' : c.tier === 'P2' ? 'warning' : 'info'} collapsible={false}
        title={`Why ${TIER[c.tier].label}`} description={c.reason} />
      {c.lookalike && ['new', 'investigating'].includes(c.status) &&
        <LookalikeBanner caseId={c.id} raised={c.tier === 'P1'} like={c.lookalike} onOpen={setId} onSaved={u => { setC(u); onChanged?.(); }} />}
      <StatusEditor key={`status-${c.id}-${c.events.length}`} c={c} onSaved={u => { setC(u); onChanged?.(); }} />
      <FollowUpSection c={c} onSaved={u => { setC(u); onChanged?.(); }} />
      <AiResultSection c={c} />
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Button size="sm" label="Allowlist…" onClick={() => setAllowing(true)} />
        <Text type="supporting" color="secondary">Harmless? Close this and every case with the same signals (threat + indicator) at once.</Text>
      </HStack>
      {notice && <Banner status="success" title={notice} />}
      <AllowlistDialog c={c} isOpen={allowing} onClose={() => setAllowing(false)}
        onDone={n => { setAllowing(false); setNotice(`Allowlisted; ${n} case${n === 1 ? '' : 's'} closed as benign.`); reload(); onChanged?.(); }} />
      <MetadataList columns="single">
        <MetadataListItem label="Category">{c.category}</MetadataListItem>
        <MetadataListItem label="Highest severity">{c.top_severity}</MetadataListItem>
        <MetadataListItem label="Action">{c.actions.join(', ')}</MetadataListItem>
        <MetadataListItem label="MITRE ATT&CK">{c.mitre ? `${c.mitre} ${c.mitre_name}` : '—'}</MetadataListItem>
        {c.domains.distinct > 0 && (
          <MetadataListItem label="Domains">
            {fmt(c.domains.distinct)} distinct · {fmt(c.domains.base_distinct)} base domain{c.domains.base_distinct === 1 ? '' : 's'}
            {' '}(top: {c.domains.top.slice(0, 3).map(d => `${d.domain} ${fmt(d.logs)}`).join(', ')})
          </MetadataListItem>
        )}
      </MetadataList>
      {timeline.length > 0 && (
        <VStack gap={2}>
          <Heading level={4} accessibilityLevel={3}>Daily activity</Heading>
          <ResponsiveContainer width="100%" height={70}>
            <BarChart data={timeline} margin={{top: 2, right: 0, left: 0, bottom: 0}}>
              <XAxis dataKey="d" hide />
              <Tooltip formatter={(v: number) => [fmt(v), 'log']} />
              <Bar dataKey="v" fill="var(--color-data-categorical-blue)" radius={[2, 2, 0, 0]} maxBarSize={24} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </VStack>
      )}
      <TrafficFlow flow={c.flow} iocs={c.iocs} inbound={c.inbound} isDns={c.category.startsWith('dns')} entity={c.entity}
        pick={pick} onPick={setPick} />
      <Iocs c={c} onEnriched={setC} />
      {c.related.length > 0 && <Related key={`related-${c.id}-${c.events.length}`} caseId={c.id} related={c.related} onOpen={setId}
        onDone={() => { reload(); onChanged?.(); }} />}
      {c.packets.length > 0 && <Packets caseId={c.id} packets={c.packets} />}
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={3}>Suggested playbook</Heading>
        {c.playbook.map((s, i) => (
          <CheckboxInput key={i} label={s} value={!!done[i]} onChange={v => setDone({...done, [i]: v})} />
        ))}
      </VStack>
      <VStack gap={2}>
        <Heading level={4} accessibilityLevel={3}>
          Evidence ({pick ? `${fmt(shown.length)} of the ` : ''}latest {fmt(c.evidence.length)} logs)
        </Heading>
        <Table data={rows as any} columns={cols as any} idKey="id" density="compact" textOverflow="truncate" />
      </VStack>
      </div>
    </VStack>
  );
}

/** Note recorded on a case closed because it looks like an earlier one. */
export const lookalikeNote = (like: Lookalike) => `Same as ${like.id}${like.note ? `: ${like.note}` : ''}`;

/** This open case shares two or more signals with a closed case. False positive or benign: offer the same verdict in
 * one click, with that case's note, instead of investigating again. Resolved true positive: warn, never close. */
function LookalikeBanner({caseId, raised, like, onOpen, onSaved}: {caseId: string; raised: boolean; like: Lookalike; onOpen: (id: string) => void;
  onSaved: (c: CaseDetail) => void}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const verdict = STATUS[like.status].label;
  if (like.kind === 'threat') return (
    <Banner status="error" collapsible={false} title={`Looks like ${like.id}, a confirmed threat (${verdict})`}
      description={<>Shares {like.shared.join(', ')}. {raised
        ? 'This may be the same threat on another user or host, so the case is raised to P1: check the host now.'
        : 'The firewall blocked all of this traffic from the internet, so the case keeps its own priority.'}{like.note && <> Note on {like.id}: “{like.note}”</>}</>}
      endContent={<Button variant="ghost" size="sm" label={`Open ${like.id}`} onClick={() => onOpen(like.id)} />} />
  );
  const apply = async () => {
    setBusy(true); setErr(null);
    try { onSaved(await api.setStatus(caseId, like.status, lookalikeNote(like))); }
    catch (e: any) { setErr(String(e.message ?? e)); setBusy(false); }
  };
  return (
    <Banner status="info" collapsible={false} title={`Looks like ${like.id}, closed as ${verdict}`}
      description={<>Shares {like.shared.join(', ')}.{like.note && <> Its note: “{like.note}”</>}
        {err && <> Could not update the case: {err}</>}</>}
      endContent={<HStack gap={1}>
        <Button variant="ghost" size="sm" label={`Open ${like.id}`} onClick={() => onOpen(like.id)} />
        <Button size="sm" label={`Close as ${verdict}`} isLoading={busy} onClick={apply} />
      </HStack>} />
  );
}

const isOpen = (r: RelatedCase) => r.status === 'new' || r.status === 'investigating';
const RELATED_PAGE = 10;
const RELATED_TOP = 20;  // cases in the topology, as in cases.py
type Show = 'open' | 'closed' | 'all';

/** Cases that share signals with this one; tick some, all open ones sharing every chosen signal, or (with no signal
 * chosen) all open ones sharing two or more signals, to change them together. Picked firewall actions narrow the tick
 * to cases whose every action was picked, so a case with one allowed log is not closed with the blocked ones.
 * The tick covers every page, so cases closed earlier never hide the open ones. */
function Related({caseId, related, onOpen, onDone}: {caseId: string; related: RelatedCase[]; onOpen: (id: string) => void; onDone: () => void}) {
  const [view, setView] = useState('topology');
  const open = useMemo(() => related.filter(isOpen), [related]);
  const closed = useMemo(() => related.filter(r => !isOpen(r)), [related]);
  const [show, setShow] = useState<Show>(open.length ? 'open' : 'closed');
  const [page, setPage] = useState(1);
  const listed = {open, closed, all: related}[show];
  const at = Math.min(page, Math.max(1, Math.ceil(listed.length / RELATED_PAGE)));  // a bulk close shortens the list
  const rows = listed.slice((at - 1) * RELATED_PAGE, at * RELATED_PAGE);
  // Every signal shared by an open related case, with how many open cases share it; most shared first.
  const signals = useMemo(() => {
    const counts = new Map<string, number>();
    open.forEach(r => r.shared.forEach(s => counts.set(s, (counts.get(s) ?? 0) + 1)));
    return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [related]);
  const actions = useMemo(() => {
    const counts = new Map<string, number>();
    open.forEach(r => r.actions.forEach(a => counts.set(a, (counts.get(a) ?? 0) + 1)));
    return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [related]);
  const [chosen, setChosen] = useState<string[]>([]);
  const [chosenActions, setChosenActions] = useState<string[]>([]);
  const matching = useMemo(() => open.filter(r =>
    (chosen.length ? chosen.every(s => r.shared.includes(s)) : r.shared.length >= 2) &&
    (!chosenActions.length || r.actions.every(a => chosenActions.includes(a)))).map(r => r.id), [open, chosen, chosenActions]);
  const tickLabel = [
    `Tick ${matching.length} open sharing `,
    chosen.length ? (chosen.length > 1 ? `all ${chosen.length} signals` : chosen[0]) : '2+ signals',
    chosenActions.length ? `, only ${chosenActions.join(' / ')}` : '',
  ].join('');
  const clear = (chosen.length > 0 || chosenActions.length > 0) &&
    <Button variant="ghost" size="sm" label="Clear" icon={<Icon icon={XMarkIcon} />} onClick={() => { setChosen([]); setChosenActions([]); }} />;
  const [picked, setPicked] = useState<string[]>([]);
  const hidden = picked.filter(id => !rows.some(r => r.id === id)).length;
  const [status, setStatus] = useState<Status>('false_positive');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const apply = async () => {
    setBusy(true); setErr(null);
    try { await api.bulkStatus(picked, status, note.trim() || null); setPicked([]); setNote(''); setPage(1); onDone(); }
    catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <VStack gap={2}>
      <HStack gap={2} vAlign="center" hAlign="between" wrap="wrap">
        <Heading level={4} accessibilityLevel={3}>Related cases ({related.length})</Heading>
        <SegmentedControl label="Related cases view" size="sm" value={view} onChange={setView}>
          <SegmentedControlItem value="topology" label="Topology" />
          <SegmentedControlItem value="list" label="List" />
        </SegmentedControl>
      </HStack>
      {view === 'topology' ? <>
        <Text type="supporting" color="secondary">How this case connects to others through shared indicators and the threat signature, over every log of each case.
          {related.length > RELATED_TOP && ` Shows the ${RELATED_TOP} cases sharing most signals; List has all ${related.length}.`}</Text>
        <Topology caseId={caseId} onOpen={onOpen} />
      </> : <>
        <Text type="supporting" color="secondary">Cases sharing an indicator or the threat signature; more shared signals first.</Text>
        <HStack>
          <SegmentedControl label="Related cases status" size="sm" value={show} onChange={v => { setShow(v as Show); setPage(1); }}>
            <SegmentedControlItem value="open" label={`Open (${open.length})`} />
            <SegmentedControlItem value="closed" label={`Closed (${closed.length})`} />
            <SegmentedControlItem value="all" label={`All (${related.length})`} />
          </SegmentedControl>
        </HStack>
        {!listed.length && <Text color="secondary">{show === 'open' ? 'Every related case is closed.' : 'No related case is closed yet.'}</Text>}
        <List hasDividers density="compact">
          {rows.map(r => (
            <ListItem key={r.id} label={`${r.entity} · ${r.threat}`} description={`${r.id} · shares ${r.shared.join(', ')} · ${r.actions.join(', ')}`}
              startContent={<span onClick={e => e.stopPropagation()}><CheckboxInput label={`Select ${r.id}`} isLabelHidden value={picked.includes(r.id)}
                onChange={v => setPicked(p => v ? [...p, r.id] : p.filter(x => x !== r.id))} /></span>}
              onClick={() => onOpen(r.id)} endContent={<HStack gap={1}><StatusBadge status={r.status} /><TierBadge tier={r.tier} /></HStack>} />
          ))}
        </List>
        {listed.length > RELATED_PAGE && <Pagination label="Related cases pages" size="sm" variant="count" page={at} onChange={setPage}
          totalItems={listed.length} pageSize={RELATED_PAGE} />}
        {signals.length > 0 && (
          <VStack gap={1}>
            <Text type="supporting" color="secondary">
              Pick signals to tick the open cases sharing all of them; with none picked, the open cases sharing two or more
              signals are ticked. Pick actions to tick only cases whose logs all had one of those actions. Cases on the other
              pages are ticked too.
            </Text>
            <HStack gap={1} wrap="wrap" vAlign="center">
              <span style={{width: 64}}><Text type="supporting" weight="semibold">Signals</Text></span>
              {signals.map(([s, n]) => (
                <ToggleButton key={s} size="sm" label={`${s} (${n})`} isPressed={chosen.includes(s)}
                  onPressedChange={on => setChosen(c => on ? [...c, s] : c.filter(x => x !== s))} />
              ))}
              {!actions.length && clear}
            </HStack>
            {actions.length > 0 && (
              <HStack gap={1} wrap="wrap" vAlign="center">
                <span style={{width: 64}}><Text type="supporting" weight="semibold">Actions</Text></span>
                {actions.map(([a, n]) => (
                  <ToggleButton key={a} size="sm" label={`${a} (${n})`} isPressed={chosenActions.includes(a)}
                    onPressedChange={on => setChosenActions(c => on ? [...c, a] : c.filter(x => x !== a))} />
                ))}
                {clear}
              </HStack>
            )}
          </VStack>
        )}
        <HStack gap={2} vAlign="end" wrap="wrap">
          <Selector label="Set status of the ticked cases" value={status} options={STATUS_OPTIONS} onChange={v => v && setStatus(v as Status)} width={220} />
          <TextInput label="Note" value={note} onChange={setNote} placeholder="Optional" width={240} />
          <Button variant="ghost" isDisabled={!matching.length} onClick={() => setPicked(matching)} label={tickLabel} />
          <Button label={`Apply to ${picked.length}`} isDisabled={!picked.length} isLoading={busy} onClick={apply} />
        </HStack>
        {hidden > 0 && <Text type="supporting" color="secondary">
          {picked.length} case{picked.length === 1 ? '' : 's'} ticked, {hidden} of them not shown on this page.
        </Text>}
        {err && <Banner status="error" title="Could not update the cases" description={err} />}
      </>}
    </VStack>
  );
}
