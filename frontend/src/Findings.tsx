import {useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Badge} from '@astryxdesign/core/Badge';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {Drawer} from '@astryxdesign/core/Drawer';
import {Divider} from '@astryxdesign/core/Divider';
import {Link} from '@astryxdesign/core/Link';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {TextArea} from '@astryxdesign/core/TextArea';
import {TextInput} from '@astryxdesign/core/TextInput';
import {fmt, type Finding, type FindingReview, type FindingTexts, type Placement, type ReportEdits} from './api';
import {CasePanel} from './CasePanel';
import {StatusBadge, TierBadge} from './ui';

const STATE_BADGE: Record<Finding['state'], 'error' | 'warning' | 'info' | 'neutral'> =
  {action: 'error', policy: 'warning', review: 'info', closed: 'neutral'};
/** The customer reads f.state_label ("Needs your action"); on this screen "your" would be the analyst. */
const STATE_LABEL: Record<Finding['state'], string> =
  {action: 'Customer action', policy: 'Policy change', review: 'Under review', closed: 'Closed'};
const WARNING_TITLE = {contradiction: 'Note and action disagree', no_verdict: 'Cases without a verdict', partial_month: 'The month is not complete'};
const plural = (n: number, one: string, many = `${one}s`) => `${fmt(n)} ${n === 1 ? one : many}`;

/** Why the tool put these cases together (the rules in findings.py). */
function groupedBy(f: Finding): string {
  switch (f.kind) {
    case 'user': return 'Same user, several bad domains';
    case 'domain': return 'Same domain, several users';
    case 'gap': return `Same policy gap (${f.gap})`;
    case 'outbound': return 'Outbound and let through';
    case 'split': return 'Split off by you';
    default: return 'Same kind of threat';
  }
}

const without = <T,>(map: Record<string, T> | undefined, drop: (key: string, value: T) => boolean) =>
  Object.fromEntries(Object.entries(map ?? {}).filter(([k, v]) => !drop(k, v)));

/** The review step before the export: every P1/P2 case, and P3 with High/Critical threats, grouped into findings, with what to fix first. */
export function FindingsReview({review, edits, isBusy, onEdit, onCaseChanged}: {
  review: FindingReview; edits: ReportEdits; isBusy: boolean; onEdit: (e: ReportEdits) => void; onCaseChanged: () => void;
}) {
  const [picked, setPicked] = useState<string[]>([]);
  const [openCase, setOpenCase] = useState<string | null>(null);
  const {findings, coverage, warnings} = review;
  const chosen = findings.filter(f => picked.includes(f.key));
  const merge = () => {
    const [into, ...rest] = chosen;
    onEdit({...edits, merged: {...edits.merged, ...Object.fromEntries(rest.map(f => [f.key, into.key]))}});
    setPicked([]);
  };
  return (
    <VStack gap={3}>
      <Banner status="success" collapsible={false}
        title={`All ${plural(coverage.cases, 'P1/P2 case')} of the period ${coverage.cases === 1 ? 'is' : 'are'} in ${plural(coverage.findings, 'finding')}`}
        description={(coverage.high_p3 ? `Also in the findings: ${plural(coverage.high_p3, 'P3 case')} with High or Critical threats. ` : '')
          + 'Every one of them goes to Excel, so there is no case to pick by hand. Word explains the findings that matter and gives the others one line.'} />
      {warnings.length > 0 && (
        <Banner status="warning" title={`${plural(warnings.length, 'thing')} to check before the export`} collapsible={{defaultIsOpen: true}}>
          <VStack gap={3}>
            {warnings.map(w => (
              <VStack gap={1} key={w.kind + w.finding}>
                <Text><strong>{WARNING_TITLE[w.kind]}.</strong> {w.text}</Text>
                {w.case_ids.length > 0 && <CaseLinks ids={w.case_ids} onOpen={setOpenCase} />}
              </VStack>
            ))}
          </VStack>
        </Banner>
      )}
      <Card>
        <VStack gap={3}>
          <HStack gap={3} vAlign="center" hAlign="between" wrap="wrap">
            <Heading level={4} accessibilityLevel={2}>Findings ({findings.length})</Heading>
            <HStack gap={2} vAlign="center">
              {chosen.length > 0 && <Text type="supporting" color="secondary">
                {chosen.length === 1 ? 'Tick one more to merge' : `Into ${chosen[0].id}`}</Text>}
              <Button size="sm" label="Merge ticked findings" isDisabled={isBusy || chosen.length < 2} onClick={merge} />
            </HStack>
          </HStack>
          {findings.length === 0 && <Text color="secondary">No P1/P2 case, no High or Critical threat and no policy gap in this period.</Text>}
          {findings.map(f => (
            <VStack gap={3} key={f.key}>
              <Divider />
              <FindingRow f={f} edits={edits} isBusy={isBusy} onEdit={onEdit} onOpenCase={setOpenCase}
                isPicked={picked.includes(f.key)}
                onPick={on => setPicked(on ? [...picked, f.key] : picked.filter(k => k !== f.key))} />
            </VStack>
          ))}
        </VStack>
      </Card>
      <Drawer isOpen={openCase !== null} onOpenChange={on => { if (!on) setOpenCase(null); }} label="Case details" width={900} padding={6}>
        {openCase && <CasePanel id={openCase} onChanged={onCaseChanged} />}
      </Drawer>
    </VStack>
  );
}

const FEW = 8;
function CaseLinks({ids, onOpen}: {ids: string[]; onOpen: (id: string) => void}) {
  const [all, setAll] = useState(false);
  return (
    <HStack gap={2} wrap="wrap">
      {(all ? ids : ids.slice(0, FEW)).map(id => <Link key={id} hasUnderline onClick={() => onOpen(id)}>{id}</Link>)}
      {!all && ids.length > FEW && <Link hasUnderline onClick={() => setAll(true)}>{`and ${fmt(ids.length - FEW)} more`}</Link>}
    </HStack>
  );
}

function FindingRow({f, edits, isBusy, onEdit, onOpenCase, isPicked, onPick}: {
  f: Finding; edits: ReportEdits; isBusy: boolean; onEdit: (e: ReportEdits) => void; onOpenCase: (id: string) => void;
  isPicked: boolean; onPick: (on: boolean) => void;
}) {
  const [open, setOpen] = useState(false);
  const hasMerged = Object.values(edits.merged ?? {}).includes(f.key);
  const splitId = f.kind === 'split' ? f.key.slice('split:'.length) : null;
  const place = (p: string) => onEdit({...edits, placement: {...edits.placement, [f.key]: p as Placement}});
  return (
    <VStack gap={2}>
      <HStack gap={3} vAlign="center" hAlign="between" wrap="wrap">
        <HStack gap={2} vAlign="center" wrap="wrap">
          <CheckboxInput label={`Tick ${f.id} to merge`} isLabelHidden value={isPicked} onChange={onPick} />
          <TierBadge tier={f.priority} />
          <Text weight="semibold">{f.id} · {f.title}</Text>
          {f.edited && <Badge variant="neutral" label="Edited" />}
        </HStack>
        <SegmentedControl size="sm" label={`Where ${f.id} goes`} value={f.placement} onChange={place} isDisabled={isBusy}>
          <SegmentedControlItem value="word" label="Word + Excel" />
          <SegmentedControlItem value="excel" label="Excel only" />
        </SegmentedControl>
      </HStack>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge variant={STATE_BADGE[f.state]} label={STATE_LABEL[f.state]} />
        <Text type="supporting" color="secondary">
          {groupedBy(f)} · {plural(f.case_ids.length, 'case')} · {plural(f.logs, f.unit)}, {f.allowed ? `${fmt(f.allowed)} let through` : 'all stopped'}
          {f.open_cases > 0 && ` · ${fmt(f.open_cases)} without a verdict`}
        </Text>
        <Link hasUnderline onClick={() => setOpen(!open)}>{open ? 'Hide details' : 'Edit text and cases'}</Link>
        {hasMerged && <Link hasUnderline onClick={() => onEdit({...edits, merged: without(edits.merged, (_, into) => into === f.key)})}>Undo merge</Link>}
        {splitId && <Link hasUnderline onClick={() => onEdit({...edits, splits: without(edits.splits, (_, to) => to === splitId)})}>Undo split</Link>}
      </HStack>
      {f.actions.map(a => <Text key={a.id}>{a.id} · {a.text}</Text>)}
      {open && <FindingDetails key={JSON.stringify(edits.texts?.[f.key] ?? null)} f={f} edits={edits} isBusy={isBusy} onEdit={onEdit} onOpenCase={onOpenCase} />}
    </VStack>
  );
}

function FindingDetails({f, edits, isBusy, onEdit, onOpenCase}: {
  f: Finding; edits: ReportEdits; isBusy: boolean; onEdit: (e: ReportEdits) => void; onOpenCase: (id: string) => void;
}) {
  // Policy changes that only came along with this finding are not edited here. The rest is saved as one action.
  const own = f.actions.filter(a => a.gaps.length === 0 || (f.gap !== null && a.gaps.includes(f.gap)));
  const shown: Required<FindingTexts> = {title: f.title, what: f.what, meaning: f.meaning,
    action: own.map(a => a.text).join(' '), done: own.map(a => a.done).join(' ')};
  const [t, setT] = useState(shown);
  const [split, setSplit] = useState<string[]>([]);
  const changed = (Object.keys(shown) as (keyof FindingTexts)[]).filter(k => t[k] !== shown[k]);
  const saveTexts = () => {
    const keys = changed.some(k => k === 'action' || k === 'done') ? new Set([...changed, 'action', 'done'] as const) : changed;
    onEdit({...edits, texts: {...edits.texts,
      [f.key]: {...edits.texts?.[f.key], ...Object.fromEntries([...keys].map(k => [k, t[k]]))}}});
  };
  const reset = () => onEdit({...edits, texts: without(edits.texts, k => k === f.key)});
  return (
    <VStack gap={3}>
      <TextInput label="Title" value={t.title} onChange={v => setT({...t, title: v})} />
      <TextArea label="What we saw" value={t.what} onChange={v => setT({...t, what: v})} rows={2} />
      <TextArea label="What it means" value={t.meaning} onChange={v => setT({...t, meaning: v})} rows={2} />
      <TextArea label="Action for the customer" description="Leave empty when the customer has nothing to do." value={t.action}
        onChange={v => setT({...t, action: v})} rows={2} />
      <TextInput label="Done when" value={t.done} onChange={v => setT({...t, done: v})} />
      <HStack gap={2}>
        <Button size="sm" variant="primary" label="Save text" isDisabled={isBusy || changed.length === 0} onClick={saveTexts} />
        {f.edited && <Button size="sm" variant="ghost" label="Back to the tool's text" isDisabled={isBusy} onClick={reset} />}
      </HStack>
      {f.cases.length > 0 && (
        <VStack gap={2}>
          <HStack gap={3} vAlign="center" hAlign="between" wrap="wrap">
            <Text weight="semibold">Cases</Text>
            <Button size="sm" label="Split ticked cases into their own finding"
              isDisabled={isBusy || split.length === 0 || split.length === f.cases.length}
              onClick={() => onEdit({...edits, splits: {...edits.splits, ...Object.fromEntries(split.map(id => [id, split[0]]))}})} />
          </HStack>
          <div style={{maxHeight: 320, overflowY: 'auto'}}>
            <VStack gap={1}>
              {f.cases.map(c => (
                <HStack key={c.id} gap={2} vAlign="center" wrap="wrap">
                  <CheckboxInput label={`Tick ${c.id} to split it off`} isLabelHidden value={split.includes(c.id)}
                    onChange={on => setSplit(on ? [...split, c.id] : split.filter(x => x !== c.id))} />
                  <Link hasUnderline onClick={() => onOpenCase(c.id)}>{c.id}</Link>
                  <Text>{c.entity} · {c.threat}</Text>
                  <TierBadge tier={c.tier} /><StatusBadge status={c.status} />
                  <Text type="supporting" color="secondary">{plural(c.logs, 'log')}{c.allowed ? `, ${fmt(c.allowed)} let through` : ''}</Text>
                </HStack>
              ))}
            </VStack>
          </div>
        </VStack>
      )}
    </VStack>
  );
}
