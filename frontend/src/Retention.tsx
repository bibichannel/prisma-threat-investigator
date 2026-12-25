import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Selector} from '@astryxdesign/core/Selector';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {api, fmt, type RetentionSettings} from './api';

const label = (months: number, standard: number) =>
  months === 0 ? 'Keep everything' : `${months} months${months === standard ? ' (default)' : ''}`;

/** How long each tenant's raw logs are kept. A shorter period deletes logs, so the button says how many. */
export function RetentionCard({onMessage}: {onMessage: (m: {ok: boolean; text: string}) => void}) {
  const [s, setS] = useState<RetentionSettings | null>(null);
  const [picked, setPicked] = useState<Record<string, number>>({});
  const [busy, setBusy] = useState(false);
  const fail = (e: any) => onMessage({ok: false, text: String(e.message ?? e)});
  useEffect(() => { api.retention().then(setS).catch(fail); }, []);
  if (!s) return null;
  const changed = s.tenants.filter(t => (picked[t.tenant] ?? t.months) !== t.months);
  const losing = changed.map(t => ({tenant: t.tenant, logs: t.deletes[picked[t.tenant]]})).filter(t => t.logs > 0);
  const lost = losing.reduce((n, t) => n + t.logs, 0);
  const save = () => {
    setBusy(true);
    api.saveRetention(Object.fromEntries(changed.map(t => [t.tenant, picked[t.tenant]])), lost > 0)
      .then(x => { setS(x); setPicked({}); onMessage({ok: true, text: lost ? `Log retention saved, ${fmt(lost)} logs deleted` : 'Log retention saved'}); })
      .catch(fail).finally(() => setBusy(false));
  };
  const options = s.periods.map(m => ({value: String(m), label: label(m, s.default)}));
  return (
    <Card>
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={2}>Raw log retention</Heading>
        <Text color="secondary">Counted back from the newest log of each tenant. Older logs are deleted after each import; cases, verdicts and history are always kept.</Text>
        {s.tenants.length === 0 ? <Text type="supporting" color="secondary">Import logs first: each tenant then gets a row here.</Text> : <>
          <Table idKey="tenant" data={s.tenants as any} columns={[
            {key: 'tenant', header: 'Tenant', width: proportional(1)},
            {key: 'logs', header: 'Logs stored', width: pixel(130), renderCell: (t: any) => fmt(t.logs)},
            {key: 'oldest', header: 'Oldest log', width: pixel(130), renderCell: (t: any) => t.oldest?.slice(0, 10) ?? '–'},
            {key: 'months', header: 'Keep for', width: pixel(250), renderCell: (t: any) => (
              <Selector label={`Keep the logs of ${t.tenant} for`} isLabelHidden width={220} options={options}
                value={String(picked[t.tenant] ?? t.months)} onChange={v => v && setPicked({...picked, [t.tenant]: Number(v)})} />)},
          ] as any} />
          {lost > 0 && <Banner status="warning" collapsible={false} title={`${fmt(lost)} logs will be deleted`}
            description={`${losing.map(t => `${t.tenant} ${fmt(t.logs)}`).join(' · ')}. This cannot be undone. Their cases stay.`} />}
          <HStack><Button variant={lost ? 'destructive' : 'primary'} label={lost ? `Delete ${fmt(lost)} logs and save` : 'Save'}
            isDisabled={!changed.length} isLoading={busy} onClick={save} /></HStack>
          <Text type="supporting" color="secondary">A longer period keeps logs from now on. Logs already deleted do not come back, also not by importing their file again.</Text>
        </>}
      </VStack>
    </Card>
  );
}
