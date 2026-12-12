import {useEffect, useMemo, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Spinner} from '@astryxdesign/core/Spinner';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {geoNaturalEarth1, geoPath, type GeoPermissibleObjects} from 'd3-geo';
import {feature} from 'topojson-client';
import {alpha2ToNumeric} from 'i18n-iso-countries';
import {fmt, type Geo} from './api';

type Mode = 'inbound' | 'outbound';
/** One country in the current view; `count` and `flagged` are the view's second and third columns. */
type Row = {country: string; logs: number; count: number; flagged: number};
type Shape = {id: string; d: string; area: number; centroid: [number, number]};

const W = 900, H = 440;
const STEPS = 4;  // colour steps 2-5 of the ramp; step 1 is too close to the empty-country grey
const HUE: Record<Mode, string> = {inbound: 'blue', outbound: 'orange'};
const MODE_TEXT: Record<Mode, {title: string; count: string; flagged: string; note: string}> = {
  inbound: {title: 'Attacks from the internet', count: 'Attacking IPs', flagged: 'Allowed',
    note: 'Source country of inbound threat logs. VPNs, proxies and cloud hosting make the country a hint, not proof of who is behind an attack.'},
  outbound: {title: 'Allowed traffic to the internet', count: 'Users / hosts', flagged: 'High/Critical',
    note: 'Destination country of threat traffic that was let through (alert/allow). Unusual countries here are candidates for a region block.'},
};
const regionName = new Intl.DisplayNames(['en'], {type: 'region'});
const countryName = (code: string) => { try { return regionName.of(code) ?? code; } catch { return code; } };

let shapesPromise: Promise<Shape[]> | null = null;
function loadShapes(): Promise<Shape[]> {
  shapesPromise ??= import('world-atlas/countries-50m.json').then(m => {
    const topo = (m as any).default ?? m;
    const fc = feature(topo, topo.objects.countries) as any;
    const projection = geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]], {type: 'Sphere'} as GeoPermissibleObjects);
    const path = geoPath(projection);
    return fc.features.filter((f: any) => f.id !== '010').map((f: any) => ({  // no Antarctica
      id: String(f.id), d: path(f) ?? '', area: path.area(f), centroid: path.centroid(f) as [number, number],
    }));
  });
  return shapesPromise;
}

/** Log-scaled bins, so one noisy country does not wash out the rest. */
function binOf(n: number, max: number) {
  if (!n) return 0;
  return Math.max(1, Math.ceil((STEPS * Math.log10(n + 1)) / Math.log10(max + 1)));
}

export function ThreatMap({geo}: {geo: Geo}) {
  const [mode, setMode] = useState<Mode>('inbound');
  useEffect(() => { setMode(geo.inbound.length || !geo.outbound_allowed.length ? 'inbound' : 'outbound'); setHover(null); }, [geo]);
  const [shapes, setShapes] = useState<Shape[] | null>(null);
  const [hover, setHover] = useState<{row: Row; x: number; y: number; right: boolean} | null>(null);
  useEffect(() => { loadShapes().then(setShapes); }, []);

  const rows: Row[] = useMemo(() => mode === 'inbound'
    ? geo.inbound.map(r => ({country: r.country, logs: r.logs, count: r.sources, flagged: r.allowed}))
    : geo.outbound_allowed.map(r => ({country: r.country, logs: r.logs, count: r.users, flagged: r.high})), [geo, mode]);
  const byNumeric = useMemo(() => new Map(rows.map(r => [alpha2ToNumeric(r.country) ?? '', r])), [rows]);
  const track = (row: Row) => (e: React.MouseEvent<SVGElement>) => {
    const box = (e.currentTarget.ownerSVGElement ?? e.currentTarget).getBoundingClientRect();
    const x = e.clientX - box.left, y = e.clientY - box.top;
    setHover({row, x, y, right: x > box.width * 0.6});
  };
  const max = Math.max(1, ...rows.map(r => r.logs));
  const fill = (bin: number) => bin ? `var(--color-data-${HUE[mode]}-${bin + 1})` : 'var(--color-background-muted)';
  const text = MODE_TEXT[mode];
  const limits = Array.from({length: STEPS}, (_, i) => Math.round(10 ** (((i + 1) * Math.log10(max + 1)) / STEPS) - 1));

  return (
    <Card>
      <VStack gap={3}>
        <HStack hAlign="between" vAlign="center" wrap="wrap" gap={3}>
          <VStack gap={1}>
            <Heading level={4} accessibilityLevel={2}>Threat map · {text.title}</Heading>
            <Text type="supporting" color="secondary">{text.note}</Text>
          </VStack>
          <SegmentedControl label="Direction" value={mode} onChange={v => { setMode(v as Mode); setHover(null); }}>
            <SegmentedControlItem value="inbound" label={`Inbound (${geo.inbound.length})`} />
            <SegmentedControlItem value="outbound" label={`Outbound allowed (${geo.outbound_allowed.length})`} />
          </SegmentedControl>
        </HStack>
        <div style={{display: 'flex', flexWrap: 'wrap', gap: 16, alignItems: 'flex-start'}}>
          <div style={{position: 'relative', flex: '2 1 480px', minWidth: 0}} onMouseLeave={() => setHover(null)}>
            {!shapes ? <Spinner /> : (
              <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={`${text.title} by country`}>
                {shapes.map(s => {
                  const row = byNumeric.get(s.id);
                  return <path key={s.id} d={s.d} fill={fill(row ? binOf(row.logs, max) : 0)}
                    stroke="var(--color-background-surface, #fff)" strokeWidth={0.5}
                    onMouseMove={row ? track(row) : undefined}
                    style={{cursor: row ? 'pointer' : 'default'}} />;
                })}
                {/* small countries (Singapore, Hong Kong, Bahrain...) get a dot so they can be seen and hovered */}
                {shapes.filter(s => s.area < 30 && byNumeric.has(s.id)).map(s => {
                  const row = byNumeric.get(s.id)!;
                  return <circle key={`dot-${s.id}`} cx={s.centroid[0]} cy={s.centroid[1]} r={5}
                    fill={fill(binOf(row.logs, max))} stroke="var(--color-background-surface, #fff)" strokeWidth={2}
                    onMouseMove={track(row)} style={{cursor: 'pointer'}} />;
                })}
              </svg>
            )}
            {hover && (
              <div style={{position: 'absolute', top: hover.y + 12,
                ...(hover.right ? {right: `calc(100% - ${hover.x - 12}px)`} : {left: hover.x + 12}), pointerEvents: 'none', background: 'var(--color-background-surface, #fff)',
                border: '1px solid var(--color-border)', borderRadius: 6, padding: '6px 10px', boxShadow: '0 2px 8px rgba(0,0,0,.12)', whiteSpace: 'nowrap'}}>
                <Text weight="semibold">{countryName(hover.row.country)}</Text>
                <Text type="supporting" display="block">{fmt(hover.row.logs)} logs · {text.count}: {fmt(hover.row.count)} · {text.flagged}: {fmt(hover.row.flagged)}</Text>
              </div>
            )}
            <HStack gap={1} vAlign="center" wrap="wrap">
              <Text type="supporting" color="secondary">Logs:</Text>
              {limits.map((lim, i) => (
                <HStack key={i} gap={1} vAlign="center">
                  <span style={{width: 14, height: 10, borderRadius: 2, background: fill(i + 1), display: 'inline-block'}} />
                  <Text type="supporting" color="secondary">≤ {fmt(Math.max(1, lim))}</Text>
                </HStack>
              ))}
            </HStack>
          </div>
          <div style={{flex: '1 1 280px', minWidth: 0}}>
          <Table density="compact" idKey="country" data={rows.slice(0, 12) as any} textOverflow="truncate"
            emptyState={<EmptyState title="No country data" description="The export has no location for these logs." isCompact />} columns={[
              {key: 'country', header: 'Country', width: proportional(1), renderCell: (r: Row) => countryName(r.country)},
              {key: 'logs', header: 'Logs', align: 'end', width: pixel(80), renderCell: (r: Row) => fmt(r.logs)},
              {key: 'count', header: text.count, align: 'end', width: pixel(90), renderCell: (r: Row) => fmt(r.count)},
              {key: 'flagged', header: text.flagged, align: 'end', width: pixel(90), renderCell: (r: Row) => fmt(r.flagged)},
            ] as any} />
          </div>
        </div>
        {geo.other.length > 0 && (
          <Text type="supporting" color="secondary">
            Not on the map: {geo.other.map(o => `${o.label} (${o.code}) ${fmt(o.logs)} log${o.logs === 1 ? '' : 's'}`).join(', ')}.
          </Text>
        )}
      </VStack>
    </Card>
  );
}
