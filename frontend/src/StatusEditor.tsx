import {useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Button} from '@astryxdesign/core/Button';
import {Banner} from '@astryxdesign/core/Banner';
import {Selector} from '@astryxdesign/core/Selector';
import {TextArea} from '@astryxdesign/core/TextArea';
import {Link} from '@astryxdesign/core/Link';
import {Badge} from '@astryxdesign/core/Badge';
import {api, day, type CaseDetail, type Status} from './api';
import {Reasoning, STATUS_OPTIONS, StatusBadge} from './ui';

/** What choosing a verdict means, shown under the selector before saving. */
const VERDICT_HINT: Partial<Record<Status, string>> = {
  tp_resolved: 'A real threat that was handled. If new logs arrive later, the case is flagged Recurring.',
  benign: 'The detection was right, but the activity is expected and authorised (scanner, pentest, sanctioned tool). '
    + 'The case drops to P3 and stays there in later imports; new logs are still counted.',
  false_positive: 'The detection was wrong: the traffic is not what the signature says. '
    + 'The case drops to P3 and stays there in later imports; new logs are still counted.',
  risk_accepted: 'A real finding the customer chose to live with. Name who accepted it in the note.',
};

/** Status, verdict note and history of one case. */
export function StatusEditor({c, onSaved}: {c: CaseDetail; onSaved: (c: CaseDetail) => void}) {
  const [status, setStatus] = useState<Status>(c.status);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const changed = status !== c.status || note.trim() !== '';
  const save = async () => {
    setBusy(true); setErr(null);
    try {
      const updated = await api.setStatus(c.id, status !== c.status ? status : null, note.trim() || null);
      setNote(''); onSaved(updated);
    } catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <VStack gap={3}>
      <Heading level={4} accessibilityLevel={3}>Status and verdict</Heading>
      <HStack gap={3} vAlign="end" wrap="wrap">
        <Selector label="Status" value={status} options={STATUS_OPTIONS} onChange={v => v && setStatus(v as Status)} width={220} />
        <Button variant="primary" label="Save" isLoading={busy} isDisabled={!changed} onClick={save} />
      </HStack>
      <TextArea label="Note" value={note} onChange={setNote} placeholder="What you checked, why this verdict…" />
      {VERDICT_HINT[status] && status !== c.status && (
        <Text type="supporting" color="secondary">
          {VERDICT_HINT[status]} <Link href="#docs/triage-rules/how-to-close-a-case">How to choose a verdict</Link>
        </Text>
      )}
      {err && <Banner status="error" title="Could not save" description={err} />}
      {c.events.length > 0 && (
        <VStack gap={2}>
          <Text weight="semibold">History</Text>
          {[...c.events].reverse().map((e, i) => (
            <VStack key={i} gap={1}>
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Text type="supporting" color="secondary">{day(e.at)}{e.by ? ` · ${e.by}` : ''}</Text>
                {e.status && <StatusBadge status={e.status} />}
                {e.ai_run != null && <Badge variant="purple" label={`AI-assisted · run #${e.ai_run}`} />}
              </HStack>
              {e.note && <Reasoning text={e.note} />}
            </VStack>
          ))}
        </VStack>
      )}
    </VStack>
  );
}
