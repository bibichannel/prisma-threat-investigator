import type React from 'react';
import {HStack} from '@astryxdesign/core/HStack';
import {VStack} from '@astryxdesign/core/VStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Badge} from '@astryxdesign/core/Badge';
import {Icon} from '@astryxdesign/core/Icon';
import {Link} from '@astryxdesign/core/Link';
import {List, ListItem} from '@astryxdesign/core/List';
import {StopIcon} from '@heroicons/react/24/solid';
import type {Status, Tier} from './api';

export const TIER: Record<Tier, {label: string; color: string; badge: 'error' | 'warning' | 'neutral'}> = {
  P1: {label: 'P1 · Act now', color: 'var(--color-data-categorical-red)', badge: 'error'},
  P2: {label: 'P2 · Review', color: 'var(--color-data-categorical-orange)', badge: 'warning'},
  P3: {label: 'P3 · Stats only', color: 'var(--color-data-gray-3)', badge: 'neutral'},
};

export function TierBadge({tier}: {tier: Tier}) {
  return <Badge variant={TIER[tier].badge} label={tier} />;
}
export function ScorePill({score}: {score: number}) {
  return <Badge variant={score >= 70 ? 'error' : score >= 40 ? 'warning' : 'neutral'} label={String(score)} />;
}
export function LegendItem({color, label}: {color: string; label: string}) {
  return (
    <HStack gap={2} vAlign="center">
      <Icon icon={StopIcon} size="xsm" style={{color}} />
      <Text type="supporting" color="secondary">{label}</Text>
    </HStack>
  );
}
export function Stat({label, value, hint}: {label: string; value: string; hint?: string}) {
  return (
    <Card>
      <VStack gap={1}>
        <Text type="supporting" color="secondary">{label}</Text>
        <Heading level={2} accessibilityLevel={3}>{value}</Heading>
        {hint && <Text type="supporting" color="secondary">{hint}</Text>}
      </VStack>
    </Card>
  );
}
/** Page title with an optional "How this works" link to a section of the in-app docs (#docs/<slug>/<heading>). */
export function PageHeader({title, sub, end, help}: {title: string; sub?: string; end?: React.ReactNode; help?: string}) {
  return (
    <HStack hAlign="between" vAlign="center" wrap="wrap" gap={3}>
      <VStack gap={1}>
        <Heading level={1} accessibilityLevel={1}>{title}</Heading>
        {sub && <Text color="secondary">{sub}{help && <> <Link href={`#docs/${help}`}>How this works</Link></>}</Text>}
      </VStack>
      {end}
    </HStack>
  );
}

export const STATUS: Record<Status, {label: string; badge: 'neutral' | 'info' | 'success' | 'teal' | 'warning' | 'purple'}> = {
  new: {label: 'New', badge: 'neutral'},
  investigating: {label: 'Investigating', badge: 'info'},
  tp_resolved: {label: 'TP resolved', badge: 'success'},
  benign: {label: 'Benign', badge: 'teal'},
  false_positive: {label: 'False positive', badge: 'warning'},
  risk_accepted: {label: 'Risk accepted', badge: 'purple'},
};
export const STATUS_OPTIONS = (Object.keys(STATUS) as Status[]).map(value => ({value, label: STATUS[value].label}));

export function StatusBadge({status}: {status: Status}) {
  return <Badge variant={STATUS[status].badge} label={STATUS[status].label} />;
}
/** Badges shown next to a case: recurring true positive, new logs after a verdict. */
export function FollowUpBadges({recurring, newSince}: {recurring: boolean; newSince: number}) {
  return (
    <>
      {recurring && <Badge variant="error" label="Recurring" />}
      {!recurring && newSince > 0 && <Badge variant="neutral" label={`+${newSince} since verdict`} />}
    </>
  );
}

/** A note or AI reasoning: a paragraph, then "- " lines as a bulleted list; other text keeps its line breaks. */
export function Reasoning({text}: {text: string}) {
  const lines = text.split('\n').map(l => l.trim()).filter(Boolean);
  const points = lines.filter(l => l.startsWith('- ')).map(l => l.slice(2));
  const paragraph = lines.filter(l => !l.startsWith('- ')).join(' ');
  if (!points.length) return <div style={{whiteSpace: 'pre-wrap'}}><Text>{text}</Text></div>;
  return (
    <VStack gap={2}>
      {paragraph && <Text>{paragraph}</Text>}
      <List listStyle="disc" density="compact">
        {points.map((p, i) => <ListItem key={i} align="first-line" label={<Text>{p}</Text>} />)}
      </List>
    </VStack>
  );
}
