import {useEffect, useMemo, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Button} from '@astryxdesign/core/Button';
import {Banner} from '@astryxdesign/core/Banner';
import {Dialog} from '@astryxdesign/core/Dialog';
import {DialogHeader} from '@astryxdesign/core/Dialog';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {TextArea} from '@astryxdesign/core/TextArea';
import {Token} from '@astryxdesign/core/Token';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {api, day, fmt, type AllowPreview, type AllowRule, type AllowSignal, type CaseDetail} from './api';
import {TierBadge} from './ui';

const LABEL: Record<AllowSignal, string> = {
  threat: 'Threat', category: 'Category', user: 'User / host', domain: 'Domain', url: 'URL', ip: 'IP', hash: 'File hash',
};
type Option = {key: string; signal: AllowSignal; value: string};

/** Signals of a case the analyst can combine into a rule. */
function optionsFor(c: CaseDetail): Option[] {
  const out: Option[] = [];
  const add = (signal: AllowSignal, value?: string | null) => {
    if (value && !out.some(o => o.signal === signal && o.value === value)) out.push({key: `${signal}:${value}`, signal, value});
  };
  if (c.category !== 'dns-proxy') add('threat', c.threat);
  add('category', c.category);
  for (const i of c.iocs) if (['domain', 'url', 'ip', 'hash'].includes(i.type)) add(i.type as AllowSignal, i.value);
  if (!c.inbound) add('user', c.entity);
  return out.slice(0, 14);
}

export function describe(rule: AllowRule['conditions']) {
  return Object.entries(rule).map(([k, v]) => `${LABEL[k as AllowSignal] ?? k}: ${v}`).join(' + ');
}

/** "Allowlist" from a case: pick signals (threat + indicator by default), preview, then close the matching cases. */
export function AllowlistDialog({c, isOpen, onClose, onDone}: {c: CaseDetail; isOpen: boolean; onClose: () => void; onDone: (closed: number) => void}) {
  const options = useMemo(() => optionsFor(c), [c]);
  const [picked, setPicked] = useState<string[]>([]);
  const [note, setNote] = useState('');
  const [preview, setPreview] = useState<AllowPreview | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!isOpen) return;
    const first = (s: AllowSignal) => options.find(o => o.signal === s)?.key;
    const indicator = first('domain') ?? first('url') ?? first('hash') ?? first('ip');
    setPicked([first('threat') ?? first('category'), indicator].filter(Boolean) as string[]);
    setNote(''); setErr(null);
  }, [isOpen, options]);
  const conditions = useMemo(() => {
    const out: AllowRule['conditions'] = {};
    for (const o of options) if (picked.includes(o.key)) out[o.signal] = o.value;
    return out;
  }, [picked, options]);
  const duplicate = new Set(options.filter(o => picked.includes(o.key)).map(o => o.signal)).size !== picked.length;
  useEffect(() => {
    if (!isOpen || duplicate) { setPreview(null); return; }
    let alive = true;
    setErr(null); setPreview(null);  // never confirm against the counts of the previous ticks
    const t = setTimeout(() => {
      api.allowPreview(c.tenant, conditions).then(p => alive && setPreview(p))
        .catch(e => { if (alive) { setPreview(null); setErr(String(e.message ?? e)); } });
    }, 200);
    return () => { alive = false; clearTimeout(t); };
  }, [isOpen, conditions, duplicate, c.tenant]);
  const save = async () => {
    setBusy(true); setErr(null);
    try { const r = await api.allow(c.tenant, conditions, note.trim()); onDone(r.closed); }
    catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <Dialog isOpen={isOpen} onOpenChange={o => !o && onClose()} width={640} purpose="form" padding={5}>
      <VStack gap={4}>
        <DialogHeader title="Allowlist and close matching cases" onOpenChange={o => !o && onClose()}
          subtitle="A log is explained only when it matches every signal you tick. Pick at least two (a file hash alone is enough)." />
        <div style={{maxHeight: 280, overflowY: 'auto'}}>
        <VStack gap={2}>
          {options.map(o => (
            <CheckboxInput key={o.key} label={`${LABEL[o.signal]}: ${o.value}`} value={picked.includes(o.key)}
              onChange={v => setPicked(p => v ? [...p, o.key] : p.filter(k => k !== o.key))} />
          ))}
        </VStack>
        </div>
        {duplicate && <Banner status="warning" collapsible={false} title="Pick one value per signal type" />}
        <TextArea label="Why is this harmless?" value={note} onChange={setNote}
          placeholder="e.g. Business site confirmed by the customer's IT team on 12 Dec" />
        {err && <Banner status="error" collapsible={false} title="Not possible" description={err} />}
        {preview && (
          <VStack gap={2}>
            <Text weight="semibold">{preview.closes ? `Closes ${fmt(preview.closes)} open case${preview.closes > 1 ? 's' : ''} as false positive` : 'No open case matches every signal'}</Text>
            {!preview.closes && <Text type="supporting" color="secondary">A case closes only when all of its logs match the rule. Cases that also have logs with other indicators stay open.</Text>}
            {preview.cases.slice(0, 8).map(x => (
              <HStack key={x.id} gap={2} vAlign="center"><TierBadge tier={x.tier} /><Text type="supporting">{x.id} · {x.entity} · {x.threat}</Text></HStack>
            ))}
            {preview.closes > 8 && <Text type="supporting" color="secondary">…and {fmt(preview.closes - 8)} more.</Text>}
            <Text type="supporting" color="secondary">The rule also closes matching cases in later imports. Removing it later does not reopen cases.</Text>
          </VStack>
        )}
        <HStack gap={2} hAlign="end">
          <Button variant="ghost" label="Cancel" onClick={onClose} />
          <Button variant="primary" label={preview?.closes ? `Allowlist and close ${fmt(preview.closes)}` : 'Allowlist'} isLoading={busy}
            isDisabled={!preview || duplicate} onClick={save} />
        </HStack>
      </VStack>
    </Dialog>
  );
}

/** Settings card: every rule of the tenant, with who added it and why. */
export function AllowlistSettings({tenant}: {tenant: string}) {
  const [rules, setRules] = useState<AllowRule[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = () => api.allowlist(tenant).then(setRules).catch(e => setErr(String(e.message ?? e)));
  useEffect(() => { load(); }, [tenant]);  // eslint-disable-line react-hooks/exhaustive-deps
  const remove = (id: number) => api.removeAllow(id).then(load).catch(e => setErr(String(e.message ?? e)));
  return (
    <Card>
      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={3} accessibilityLevel={2}>Allowlist ({tenant})</Heading>
          <Text type="supporting" color="secondary">Rules added from a case with "Allowlist". Matching cases are closed as false positive, also in later imports. Removing a rule does not reopen cases.</Text>
        </VStack>
        {err && <Banner status="error" title="Could not load the allowlist" description={err} />}
        <Table density="compact" idKey="id" data={(rules ?? []) as any} textOverflow="truncate"
          emptyState={<EmptyState title={rules ? 'No rule yet' : 'Loading…'} isCompact />} columns={[
            {key: 'conditions', header: 'Signals', width: proportional(2), renderCell: (r: AllowRule) => (
              <HStack gap={1} wrap="wrap">{Object.entries(r.conditions).map(([k, v]) => <Token key={k} size="sm" label={`${LABEL[k as AllowSignal] ?? k}: ${v}`} />)}</HStack>)},
            {key: 'note', header: 'Why', width: proportional(1)},
            {key: 'created_at', header: 'Added', width: pixel(170), renderCell: (r: AllowRule) => `${day(r.created_at)}${r.created_by ? ` · ${r.created_by}` : ''}`},
            {key: 'x', header: '', width: pixel(90), renderCell: (r: AllowRule) => <Button size="sm" variant="ghost" label="Remove" onClick={() => remove(r.id)} />},
          ] as any} />
      </VStack>
    </Card>
  );
}
