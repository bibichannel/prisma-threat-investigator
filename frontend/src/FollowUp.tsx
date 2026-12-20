import {useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Badge} from '@astryxdesign/core/Badge';
import {Token} from '@astryxdesign/core/Token';
import {Link} from '@astryxdesign/core/Link';
import {Banner} from '@astryxdesign/core/Banner';
import {Selector} from '@astryxdesign/core/Selector';
import {ACTIONS, api, fmt, type Action, type CaseDetail, type FollowupRow} from './api';

type Variant = 'error' | 'warning' | 'purple' | 'info' | 'teal' | 'neutral';
export const ACTION_BADGE: Record<Action, Variant> = {
  'Block': 'error', 'Clean host': 'warning', 'Investigate': 'purple', 'Further review': 'info',
  'Tune policy': 'teal', 'No action': 'neutral',
};
const OPTIONS = ACTIONS.map(value => ({value, label: value}));

export function ActionBadge({action, prefix = ''}: {action: Action; prefix?: string}) {
  return <Badge variant={ACTION_BADGE[action]} label={`${prefix}${action}`} />;
}

/** What the firewall did with the indicator, and whether a Block from an earlier month is still not in effect. */
export function FirewallFacts({row}: {row: FollowupRow}) {
  return (
    <>
      {row.already_blocked ? <Badge variant="success" label="Already blocked" />
        : <Badge variant="error" label={`Let through · ${fmt(row.allowed_logs)} log${row.allowed_logs === 1 ? '' : 's'}`} />}
      {row.still_allowed && <Badge variant="error"
        label={`Block recommended ${row.still_allowed.since}, still allowed (${fmt(row.still_allowed.logs)} logs since)`} />}
    </>
  );
}

/** Pick the follow-up action of one indicator; "reset" goes back to the tool's suggestion. */
export function ActionPicker({c, row, onSaved}: {c: CaseDetail; row: FollowupRow; onSaved: (c: CaseDetail) => void}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const save = (action: Action | null) => {
    setBusy(true); setErr(null);
    api.setFollowup(c.id, row.type, row.target, action).then(onSaved)
      .catch(e => setErr(String(e.message ?? e))).finally(() => setBusy(false));
  };
  return (
    <HStack gap={2} vAlign="center" wrap="wrap">
      <Selector label={`Action for ${row.target}`} isLabelHidden value={row.action} options={OPTIONS} width={170}
        isDisabled={busy} onChange={v => v && v !== row.action && save(v as Action)} />
      {row.overridden && <Text type="supporting" color="secondary">
        suggested {row.suggested} · <Link onClick={() => save(null)}>reset</Link></Text>}
      {err && <Badge variant="error" label={err} />}
    </HStack>
  );
}

/** Variant A: a section of its own, one row per indicator. */
export function FollowUpSection({c, onSaved}: {c: CaseDetail; onSaved: (c: CaseDetail) => void}) {
  return (
    <VStack gap={2}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Heading level={4} accessibilityLevel={3}>Follow-up actions</Heading>
        <ActionBadge action={c.followup.action} prefix="Case: " />
      </HStack>
      <Text type="supporting" color="secondary">
        What the customer should do per indicator; this is the Action column of the report.{' '}
        <Link href="#docs/triage-rules/follow-up-actions">How actions are suggested</Link>
      </Text>
      {c.followup.rows.some(r => r.still_allowed) &&
        <Banner status="error" collapsible={false} title="A block recommended earlier is not in effect"
          description="The firewall still lets traffic to these indicators through. Check with the operations team." />}
      {c.followup.rows.length === 0 && <Text color="secondary">No indicator to act on.</Text>}
      {c.followup.rows.map(r => (
        <VStack key={`${r.type}:${r.target}`} gap={1}>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <ActionPicker c={c} row={r} onSaved={onSaved} />
            <Token size="sm" label={`${r.type}: ${r.target}`} />
            <FirewallFacts row={r} />
          </HStack>
          <Text type="supporting" color="secondary">{r.reason}</Text>
        </VStack>
      ))}
    </VStack>
  );
}

/** The follow-ups and open questions of the AI run the analyst accepted last, with each follow-up's why. Host and
 * user follow-ups have no row in the table above, so they are only shown here (issue #79). */
export function AiResultSection({c}: {c: CaseDetail}) {
  const r = c.ai_result;
  if (!r || (!r.followups.length && !r.open_questions.length)) return null;
  return (
    <VStack gap={2}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Heading level={4} accessibilityLevel={3}>From the AI investigation</Heading>
        <Badge variant="purple" label={`${r.kind === 'edited' ? 'Edited' : 'Accepted'} · run #${r.run}`} />
      </HStack>
      {r.followups.length > 0 && <VStack gap={2}>
        <Text weight="semibold">Follow-up per indicator</Text>
        {r.followups.map((f, i) => (
          <VStack key={i} gap={0.5}>
            <HStack gap={2} vAlign="center" wrap="wrap">
              <ActionBadge action={f.action} />
              <Token size="sm" label={`${f.kind ? `${f.kind}: ` : ''}${f.value}`} />
              {!f.applied && <Text type="supporting" color="secondary">not in the report's Action column</Text>}
            </HStack>
            {f.why && <Text type="supporting" color="secondary">{f.why}</Text>}
          </VStack>
        ))}
      </VStack>}
      {r.open_questions.length > 0 && <VStack gap={1}>
        <Text weight="semibold">Open questions</Text>
        {r.open_questions.map((q, i) => <Text key={i} type="supporting">{i + 1}. {q}</Text>)}
      </VStack>}
    </VStack>
  );
}
