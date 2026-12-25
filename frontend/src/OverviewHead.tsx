import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Grid} from '@astryxdesign/core/Grid';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Link} from '@astryxdesign/core/Link';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {fmt, type Impact, type Tier, type Triage} from './api';
import {TIER} from './ui';

type Props = {t: Triage; impact: Impact};
const open = (t: Triage, tier: Tier) => t.open[tier].new + t.open[tier].investigating;

/* Top of the Overview: two panels. Triage = the open workload; Exposure = what got through. */

const Swatch = ({color}: {color: string}) => (
  <span style={{width: 10, height: 10, borderRadius: 3, background: color, display: 'inline-block', flexShrink: 0}} />
);

/** One headline number with a colour key, for the two Overview panels. */
function Big({color, label, value, hint}: {color: string; label: string; value: string; hint: string}) {
  return (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center">
        <Swatch color={color} />
        <Text type="supporting" color="secondary">{label}</Text>
      </HStack>
      <span style={{fontSize: 40, lineHeight: 1.1, fontWeight: 600, fontVariantNumeric: 'tabular-nums'}}>{value}</span>
      <Text type="supporting" color="secondary">{hint}</Text>
    </VStack>
  );
}

/** Two-segment bar: allowed (red) vs blocked (gray), 2px surface gap between fills. */
function SplitBar({allowed, blocked}: {allowed: number; blocked: number}) {
  const total = Math.max(1, allowed + blocked);
  const a = (100 * allowed) / total;
  return (
    <VStack gap={2}>
      <div style={{display: 'flex', gap: 2, height: 14}} title={`${fmt(allowed)} allowed · ${fmt(blocked)} blocked`}>
        {allowed > 0 && <div style={{width: `max(${a}%, 4px)`, background: 'var(--color-data-categorical-red)', borderRadius: 4}} />}
        <div style={{flex: 1, background: 'var(--color-data-gray-3)', borderRadius: 4}} />
      </div>
      <HStack hAlign="between" gap={3} wrap="wrap">
        <HStack gap={2} vAlign="center">
          <Swatch color="var(--color-data-categorical-red)" />
          <Text type="supporting"><b>{fmt(allowed)}</b> allowed ({a.toFixed(1)}%), reached the target</Text>
        </HStack>
        <HStack gap={2} vAlign="center">
          <Swatch color="var(--color-data-gray-3)" />
          <Text type="supporting"><b>{fmt(blocked)}</b> blocked by the firewall</Text>
        </HStack>
      </HStack>
    </VStack>
  );
}

export function OverviewHead({t, impact}: Props) {
  return (
    <Grid columns={{minWidth: 420, max: 2, repeat: 'fit'}} gap={4}>
      <Card padding={5}>
        <VStack gap={5}>
          <HStack hAlign="between" vAlign="center">
            <Heading level={4} accessibilityLevel={2}>Triage</Heading>
            <Link href="#queue">Open the queue</Link>
          </HStack>
          <Grid columns={2} gap={4}>
            {(['P1', 'P2'] as Tier[]).map(tier => (
              <Big key={tier} color={TIER[tier].color} label={`Open ${TIER[tier].label}`} value={fmt(open(t, tier))}
                hint={`${fmt(t.open[tier].new)} new · ${fmt(t.open[tier].investigating)} investigating`} />
            ))}
          </Grid>
          <VStack gap={2}>
            <ProgressBar label={`P1/P2 with a verdict: ${t.decided_pct}% of ${fmt(t.p1_p2_total)}`} value={t.decided_pct} variant="success" hasValueLabel />
            <Text type="supporting" color="secondary">{fmt(t.new_last_import)} cases were new in the last import.</Text>
          </VStack>
        </VStack>
      </Card>
      <Card padding={5}>
        <VStack gap={5}>
          <HStack hAlign="between" vAlign="center">
            <Heading level={4} accessibilityLevel={2}>Exposure</Heading>
            <Link href="#insights">Compare months on Insights</Link>
          </HStack>
          <Grid columns={2} gap={4}>
            <Big color="var(--color-data-categorical-red)" label="Likely compromised hosts" value={fmt(impact.compromised_hosts)}
              hint="Users/hosts with a P1 case, incl. assets hit by allowed inbound attacks" />
            <Big color="var(--color-data-categorical-orange)" label="Assets attacked from the internet" value={fmt(impact.inbound_target_count)}
              hint={`by ${fmt(impact.inbound_source_count)} distinct source IPs`} />
          </Grid>
          <VStack gap={2}>
            <Text type="supporting" color="secondary">High/Critical logs</Text>
            <SplitBar allowed={impact.high_allowed} blocked={impact.high_blocked} />
          </VStack>
        </VStack>
      </Card>
    </Grid>
  );
}
