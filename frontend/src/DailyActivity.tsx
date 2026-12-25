import {ResponsiveContainer, BarChart, Bar, Tooltip, XAxis, YAxis} from 'recharts';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {Text} from '@astryxdesign/core/Text';
import {fmt} from './api';

type Day = {ms: number; logs: number};

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_LABELS = 8;
const LABEL_STEPS = [1, 2, 7, 14, 28, 56, 91];  // days between two axis labels
const TICK = {fill: 'var(--color-text-secondary)', fontSize: 12};
const LINE = {stroke: 'var(--color-border)'};

const date = (ms: number, options: Intl.DateTimeFormatOptions) =>
  new Date(ms).toLocaleDateString('en-GB', {timeZone: 'UTC', ...options});
const shortDate = (ms: number) => date(ms, {day: 'numeric', month: 'short'});
const fullDate = (ms: number) => date(ms, {weekday: 'short', day: 'numeric', month: 'short', year: 'numeric'});

/** Every calendar day from the first to the last one with logs: the API leaves out the days without logs. */
function everyDay(timeline: Record<string, number>): Day[] {
  const logged = new Map(Object.entries(timeline).map(([d, n]) => [Date.parse(`${d}T00:00:00Z`), n]));
  const first = Math.min(...logged.keys());
  const length = (Math.max(...logged.keys()) - first) / DAY_MS + 1;
  return Array.from({length}, (_, i) => first + i * DAY_MS).map(ms => ({ms, logs: logged.get(ms) ?? 0}));
}

/** The default Recharts tooltip is white in both themes, which hides the date in dark mode. */
function DayTooltip({active, payload}: {active?: boolean; payload?: readonly {payload?: Day}[]}) {
  const d = payload?.[0]?.payload;
  if (!active || !d) return null;
  return (
    <div style={{background: 'var(--color-background-surface)', border: '1px solid var(--color-border)', borderRadius: 8, padding: '6px 10px'}}>
      <VStack gap={0}>
        <Text weight="semibold">{fullDate(d.ms)}</Text>
        <Text type="supporting" color="secondary">{d.logs ? `${fmt(d.logs)} log${d.logs === 1 ? '' : 's'}` : 'No logs'}</Text>
      </VStack>
    </div>
  );
}

/** Logs of a case per day (UTC), with quiet days left empty so bursts and gaps show at a glance. */
export function DailyActivity({timeline}: {timeline: Record<string, number>}) {
  const active = Object.keys(timeline).length;
  if (!active) return null;
  const days = everyDay(timeline);
  const peak = Math.max(...days.map(d => d.logs));
  const step = LABEL_STEPS.find(s => days.length / s <= MAX_LABELS) ?? Math.ceil(days.length / MAX_LABELS);
  return (
    <VStack gap={2}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Heading level={4} accessibilityLevel={3}>Daily activity</Heading>
        <Text type="supporting" color="secondary">
          Logs per day (UTC){days.length > 1 && ` · logs on ${fmt(active)} of ${fmt(days.length)} days`}
        </Text>
      </HStack>
      <ResponsiveContainer width="100%" height={100}>
        <BarChart data={days} margin={{top: 4, right: 16, left: 0, bottom: 0}}>
          <XAxis dataKey="ms" ticks={days.filter((_, i) => i % step === 0).map(d => d.ms)} interval={0} tickFormatter={shortDate}
            tick={TICK} tickLine={LINE} axisLine={LINE} height={24} />
          <YAxis width="auto" domain={[0, peak]} ticks={[0, peak]} tickFormatter={fmt} tick={TICK} tickLine={false} axisLine={false} />
          <Tooltip content={<DayTooltip />} cursor={{fill: 'var(--color-border)', fillOpacity: 0.5, stroke: 'none'}} isAnimationActive={false} />
          <Bar dataKey="logs" fill="var(--color-data-categorical-blue)" radius={[2, 2, 0, 0]} maxBarSize={24} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </VStack>
  );
}
