import type React from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Grid} from '@astryxdesign/core/Grid';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {ClickableCard} from '@astryxdesign/core/ClickableCard';
import {Icon} from '@astryxdesign/core/Icon';
import {Link} from '@astryxdesign/core/Link';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {
  BoltIcon, ClipboardDocumentCheckIcon, ComputerDesktopIcon, EyeIcon, GlobeAltIcon, InboxArrowDownIcon,
  ShieldCheckIcon, ShieldExclamationIcon,
} from '@heroicons/react/24/outline';
import {fmt, type Impact, type Tier, type Triage} from './api';
import {TIER} from './ui';

type Props = {t: Triage; impact: Impact; go: (p: string) => void};
const open = (t: Triage, tier: Tier) => t.open[tier].new + t.open[tier].investigating;

/* ---------- Variant A: two panels, Triage and Exposure ---------- */

function Big({color, label, value, hint}: {color: string; label: string; value: string; hint: string}) {
  return (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center">
        <span style={{width: 10, height: 10, borderRadius: 3, background: color, display: 'inline-block'}} />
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
          <span style={{width: 10, height: 10, borderRadius: 3, background: 'var(--color-data-categorical-red)', display: 'inline-block'}} />
          <Text type="supporting"><b>{fmt(allowed)}</b> allowed ({a.toFixed(1)}%), reached the target</Text>
        </HStack>
        <HStack gap={2} vAlign="center">
          <span style={{width: 10, height: 10, borderRadius: 3, background: 'var(--color-data-gray-3)', display: 'inline-block'}} />
          <Text type="supporting"><b>{fmt(blocked)}</b> blocked by the firewall</Text>
        </HStack>
      </HStack>
    </VStack>
  );
}

export function OverviewHeadA({t, impact, go}: Props) {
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
            <Link href="#insights">Details on Insights</Link>
          </HStack>
          <Grid columns={2} gap={4}>
            <Big color="var(--color-data-categorical-red)" label="Likely compromised hosts" value={fmt(impact.compromised_hosts)}
              hint="Users/hosts with a P1 case or an allowed inbound attack" />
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

/* ---------- Variant B: accent tiles, both rows labelled the same way ---------- */

type Tone = 'red' | 'orange' | 'blue' | 'green' | 'gray';
function Tile({icon, tone, label, value, hint, onClick}: {icon: React.ComponentType<React.SVGProps<SVGSVGElement>>; tone: Tone; label: string; value: string; hint: string; onClick?: () => void}) {
  const body = (
    <HStack gap={3} vAlign="start">
      <span style={{display: 'grid', placeItems: 'center', width: 40, height: 40, borderRadius: 10, flexShrink: 0,
        background: `color-mix(in oklab, var(--color-data-categorical-${tone === 'gray' ? 'blue' : tone}) ${tone === 'gray' ? 0 : 18}%, var(--color-background-muted))`}}>
        <Icon icon={icon} size="md" color={tone} />
      </span>
      <VStack gap={0.5}>
        <Text type="supporting" color="secondary">{label}</Text>
        <span style={{fontSize: 30, lineHeight: 1.15, fontWeight: 600, fontVariantNumeric: 'tabular-nums'}}>{value}</span>
        <Text type="supporting" color="secondary">{hint}</Text>
      </VStack>
    </HStack>
  );
  return onClick ? <ClickableCard label={label} onClick={onClick} padding={4}>{body}</ClickableCard> : <Card padding={4}>{body}</Card>;
}

function Group({title, children}: {title: string; children: React.ReactNode}) {
  return (
    <VStack gap={2}>
      <Text type="supporting" color="secondary" weight="semibold">{title.toUpperCase()}</Text>
      <Grid columns={{minWidth: 220, max: 4, repeat: 'fit'}} gap={3}>{children}</Grid>
    </VStack>
  );
}

export function OverviewHeadB({t, impact, go}: Props) {
  const share = impact.high_allowed + impact.high_blocked ? (100 * impact.high_allowed) / (impact.high_allowed + impact.high_blocked) : 0;
  return (
    <VStack gap={4}>
      <Group title="Triage · what to work on">
        <Tile icon={BoltIcon} tone="red" label="Open P1 · Act now" value={fmt(open(t, 'P1'))} onClick={() => go('queue')}
          hint={`${fmt(t.open.P1.new)} new · ${fmt(t.open.P1.investigating)} investigating`} />
        <Tile icon={EyeIcon} tone="orange" label="Open P2 · Review" value={fmt(open(t, 'P2'))} onClick={() => go('queue')}
          hint={`${fmt(t.open.P2.new)} new · ${fmt(t.open.P2.investigating)} investigating`} />
        <Tile icon={InboxArrowDownIcon} tone="blue" label="New in the last import" value={fmt(t.new_last_import)} hint="Cases seen for the first time" />
        <Tile icon={ClipboardDocumentCheckIcon} tone="green" label="P1/P2 with a verdict" value={`${t.decided_pct}%`} hint={`of ${fmt(t.p1_p2_total)} P1/P2 cases`} />
      </Group>
      <Group title="Exposure · what got through">
        <Tile icon={ComputerDesktopIcon} tone="red" label="Likely compromised hosts" value={fmt(impact.compromised_hosts)} hint="P1 case or allowed inbound attack" />
        <Tile icon={ShieldExclamationIcon} tone="red" label="High/Critical allowed" value={fmt(impact.high_allowed)} hint={`${share.toFixed(1)}% of High/Critical reached the target`} />
        <Tile icon={ShieldCheckIcon} tone="green" label="High/Critical blocked" value={fmt(impact.high_blocked)} hint="Stopped by the firewall" />
        <Tile icon={GlobeAltIcon} tone="orange" label="Assets attacked from the internet" value={fmt(impact.inbound_target_count)} hint={`by ${fmt(impact.inbound_source_count)} distinct source IPs`}
          onClick={() => go('insights')} />
      </Group>
    </VStack>
  );
}
