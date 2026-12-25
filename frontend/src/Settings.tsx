import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Heading} from '@astryxdesign/core/Heading';
import {Card} from '@astryxdesign/core/Card';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Link} from '@astryxdesign/core/Link';
import {Switch} from '@astryxdesign/core/Switch';
import {Selector} from '@astryxdesign/core/Selector';
import {TextInput} from '@astryxdesign/core/TextInput';
import {TextArea} from '@astryxdesign/core/TextArea';
import {Spinner} from '@astryxdesign/core/Spinner';
import {ProgressBar} from '@astryxdesign/core/ProgressBar';
import {Dialog, DialogHeader} from '@astryxdesign/core/Dialog';
import {AllowlistSettings} from './Allowlist';
import {AiSettingsCard} from './Ai';
import {RetentionCard} from './Retention';
import {api, type EnrichSettings, type EnrichStatus, type TlsMode} from './api';
import {PageHeader} from './ui';

const KEY_LABEL: Record<string, string> = {
  virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', otx: 'AlienVault OTX (optional)',
  abusech: 'abuse.ch Auth-Key (URLhaus, ThreatFox, MalwareBazaar)', greynoise: 'GreyNoise (optional)', ipinfo: 'IPinfo token',
};

const TLS_OPTIONS: {value: TlsMode; label: string}[] = [
  {value: 'system', label: 'System trust store (recommended)'},
  {value: 'ca_bundle', label: 'Custom CA bundle (PEM file)'},
  {value: 'off', label: 'Off (temporary workaround only)'},
];

export function Settings({tenant}: {tenant: string | null}) {
  const [s, setS] = useState<EnrichSettings | null>(null);
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [suffixes, setSuffixes] = useState('');
  const [networks, setNetworks] = useState('');
  const [tlsMode, setTlsMode] = useState<TlsMode>('system');
  const [caBundle, setCaBundle] = useState('');
  const [msg, setMsg] = useState<{ok: boolean; text: string} | null>(null);
  const [status, setStatus] = useState<EnrichStatus | null>(null);
  const load = (x: EnrichSettings) => { setS(x); setSuffixes(x.internal_suffixes.join('\n')); setNetworks(x.customer_networks.join('\n')); setKeys({});
    setTlsMode(x.tls.mode); setCaBundle(x.tls.ca_bundle ?? ''); };
  useEffect(() => { api.enrichSettings().then(load).catch(e => setMsg({ok: false, text: String(e.message ?? e)})); }, []);
  useEffect(() => {
    const tick = () => api.enrichStatus().then(setStatus).catch(() => undefined);
    tick();
    const t = setInterval(tick, 2000);
    return () => clearInterval(t);
  }, []);
  if (!s) return msg ? <Banner status="error" title="Could not load settings" description={msg.text} /> : <Spinner />;

  const save = (body: Parameters<typeof api.saveEnrichSettings>[0], text: string) =>
    api.saveEnrichSettings(body).then(x => { load(x); setMsg({ok: true, text}); })
      .catch(e => setMsg({ok: false, text: String(e.message ?? e)}));
  const changed = Object.fromEntries(Object.entries(keys).filter(([, v]) => v.trim()));

  return (
    <VStack gap={5}>
      <PageHeader title="Settings" help="settings/settings" sub="AI gateway and threat-intel sources. Tokens and keys are stored only in the local database file." />
      {msg && <Banner status={msg.ok ? 'success' : 'error'} title={msg.text} />}
      <AiSettingsCard onMessage={setMsg} />
      <Card>
        <VStack gap={4}>
          <Heading level={4} accessibilityLevel={2}>API keys</Heading>
          {Object.keys(s.keys).map(k => (
            <HStack key={k} gap={3} vAlign="end" wrap="wrap">
              <TextInput type="password" width={420} label={KEY_LABEL[k] ?? k} value={keys[k] ?? ''}
                placeholder={s.keys[k] ? '•••••••• saved' : 'not set'} onChange={v => setKeys({...keys, [k]: v})} />
              {s.keys[k] && <Button variant="ghost" label="Remove" onClick={() => save({keys: {[k]: ''}}, 'Key removed')} />}
            </HStack>
          ))}
          <HStack><Button variant="primary" label="Save keys" isDisabled={!Object.keys(changed).length}
            onClick={() => save({keys: changed}, 'Keys saved')} /></HStack>
          <Text type="supporting" color="secondary">Keys can also be set as environment variables PTI_KEY_VIRUSTOTAL, PTI_KEY_ABUSEIPDB, PTI_KEY_ABUSECH… before starting the tool.</Text>
        </VStack>
      </Card>
      <Card>
        <VStack gap={2}>
          <Heading level={4} accessibilityLevel={2}>Sources</Heading>
          {s.sources.map(src => (
            <HStack key={src.name} gap={2} vAlign="center" wrap="wrap">
              <Badge variant={src.usable ? 'success' : 'neutral'} label={src.usable ? 'Active' : 'Needs key'} />
              <Text weight="semibold">{src.label}</Text>
              <Text type="supporting" color="secondary">{src.types.join(', ')}</Text>
              <Link href={src.signup} isExternalLink>sign up</Link>
            </HStack>
          ))}
        </VStack>
      </Card>
      <Card>
        <VStack gap={3}>
          <Heading level={4} accessibilityLevel={2}>Privacy and automation</Heading>
          <TextArea label="Internal domain suffixes (never sent)" description="One per line, e.g. the customer's AD or intranet domains. Private IPs are never sent."
            value={suffixes} onChange={setSuffixes} rows={5} />
          <TextArea label="Customer IP ranges (never sent, anonymised in exports)" description="The customer's own public ranges in CIDR form, one per line: egress NAT addresses, published servers. Private ranges are always internal."
            value={networks} onChange={setNetworks} rows={4} />
          <HStack><Button label="Save privacy settings" onClick={() => save({internal_suffixes: suffixes.split('\n'), customer_networks: networks.split('\n')}, 'Privacy settings saved')} /></HStack>
          <Switch label="Enrich P1/P2 IOCs automatically after each import" value={s.auto_enrich}
            onChange={v => save({auto_enrich: v}, v ? 'Automatic enrichment on' : 'Automatic enrichment off')} />
        </VStack>
      </Card>
      <RetentionCard onMessage={setMsg} />
      <PseudonymSecretCard onMessage={setMsg} />
      <Card>
        <VStack gap={3}>
          <Heading level={4} accessibilityLevel={2}>TLS verification</Heading>
          <Text color="secondary">How lookups check the certificates of threat-intel sites. Behind a corporate proxy that inspects HTTPS, the system trust store usually already has the company CA.</Text>
          {s.tls.warning && <Banner status="warning" title={s.tls.warning} />}
          {s.tls.error && <Banner status="error" title={s.tls.error} />}
          {s.tls.from_env && <Banner status="info" title="Set by environment variable PTI_TLS_VERIFY / PTI_CA_BUNDLE, which wins over this setting." />}
          <Selector label="Verify certificates with" value={tlsMode} options={TLS_OPTIONS} width={360} isDisabled={s.tls.from_env}
            onChange={v => v && setTlsMode(v as TlsMode)} />
          {tlsMode === 'ca_bundle' && <TextInput label="CA bundle path" width={420} value={caBundle} onChange={setCaBundle}
            isDisabled={s.tls.from_env} description="Full path of a PEM file on this machine, for example the company root CA." />}
          <HStack><Button label="Save TLS setting" isDisabled={s.tls.from_env}
            onClick={() => save({tls: {mode: tlsMode, ca_bundle: tlsMode === 'ca_bundle' ? caBundle : null}}, 'TLS setting saved')} /></HStack>
        </VStack>
      </Card>
      <Card>
        <VStack gap={3}>
          <Heading level={4} accessibilityLevel={2}>Background run</Heading>
          {status?.tls_warning && <Banner status="warning" title={`This run was not verified. ${status.tls_warning}`} />}
          {status?.running ? (
            <ProgressBar label={`Enriching ${status.tenant ?? ''}: ${status.done}/${status.total} IOCs`}
              value={status.total ? (100 * status.done) / status.total : 0} />
          ) : (
            <Text color="secondary">{status?.finished_at ? `Last run: ${status.tenant} · ${status.done}/${status.total} IOCs` : 'No run yet.'}</Text>
          )}
          {!!status?.unverified_runs.length && <Text type="supporting" color="secondary">Unverified runs: {status.unverified_runs.map(r => `${r.tenant} (${r.started_at.slice(0, 16).replace('T', ' ')})`).join(', ')}</Text>}
          {status && Object.entries(status.errors).map(([k, v]) => <Text key={k} type="supporting" color="secondary">{k}: {v}</Text>)}
          {tenant && <HStack><Button label={`Enrich P1/P2 of ${tenant} now`} isDisabled={status?.running}
            onClick={() => api.enrichRun(tenant).then(setStatus)} /></HStack>}
          <Text type="supporting" color="secondary">Free tiers are slow (VirusTotal: 4 lookups per minute), so a run waits between calls and uses at most 80% of each daily quota, leaving the rest for manual lookups. Up to 300 IOCs per run, leaving out those already checked: P1 before P2, traffic that got through before blocked traffic, hashes and URLs before domains before IPs. GreyNoise (25 lookups a day) is only asked for a single case: by Enrich now or an AI run on it.</Text>
        </VStack>
      </Card>
      {tenant && <AllowlistSettings tenant={tenant} />}
    </VStack>
  );
}

const MIN_SECRET = 8;
const SECRET_WARNING = 'Earlier runs and exports will no longer match new ones.';

function PseudonymSecretCard({onMessage}: {onMessage: (m: {ok: boolean; text: string}) => void}) {
  const [secret, setSecret] = useState<string | null>(null);
  const [dialog, setDialog] = useState<'generate' | 'own' | null>(null);
  const fail = (e: any) => onMessage({ok: false, text: String(e.message ?? e)});
  useEffect(() => { api.pseudonymSecret().then(x => setSecret(x.secret)).catch(fail); }, []);
  const copy = () => navigator.clipboard.writeText(secret ?? '')
    .then(() => onMessage({ok: true, text: 'Secret copied'})).catch(fail);
  const changed = (x: {secret: string}, text: string) => { setSecret(x.secret); setDialog(null); onMessage({ok: true, text}); };
  return (
    <Card>
      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={2}>Pseudonymization secret</Heading>
        <Text color="secondary">Turns user names, internal IPs, host, rule and site names into stable aliases in anonymised exports and in everything sent to the AI model. Use the same secret on every machine so aliases match across cases, runs and exports.</Text>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <TextInput width={600} label="Secret" value={secret ?? ''} isReadOnly />
          <Button label="Copy" isDisabled={!secret} onClick={copy} />
          <Button label="Generate new" onClick={() => setDialog('generate')} />
          <Button variant="ghost" label="Set your own…" onClick={() => setDialog('own')} />
        </HStack>
        <Banner status="warning" collapsible={false} title="Changing the secret changes every alias"
          description={`${SECRET_WARNING} You need at least ${MIN_SECRET} characters to set your own.`} />
      </VStack>
      <GenerateSecretDialog isOpen={dialog === 'generate'} onClose={() => setDialog(null)}
        onDone={x => changed(x, 'New secret generated')} />
      <OwnSecretDialog isOpen={dialog === 'own'} onClose={() => setDialog(null)}
        onDone={x => changed(x, 'Secret saved')} />
    </Card>
  );
}

function GenerateSecretDialog({isOpen, onClose, onDone}: {isOpen: boolean; onClose: () => void; onDone: (x: {secret: string}) => void}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const go = () => { setBusy(true); setErr(null);
    api.generatePseudonymSecret().then(onDone).catch(e => setErr(String(e.message ?? e))).finally(() => setBusy(false)); };
  return (
    <Dialog isOpen={isOpen} onOpenChange={o => !o && onClose()} width={520} purpose="form" padding={5}>
      <VStack gap={4}>
        <DialogHeader title="Generate a new secret?" onOpenChange={o => !o && onClose()} />
        <Banner status="warning" collapsible={false} title="Every alias changes" description={SECRET_WARNING} />
        {err && <Banner status="error" collapsible={false} title="Not possible" description={err} />}
        <HStack gap={2} hAlign="end">
          <Button variant="ghost" label="Cancel" onClick={onClose} />
          <Button variant="primary" label="Generate new secret" isLoading={busy} onClick={go} />
        </HStack>
      </VStack>
    </Dialog>
  );
}

function OwnSecretDialog({isOpen, onClose, onDone}: {isOpen: boolean; onClose: () => void; onDone: (x: {secret: string}) => void}) {
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (isOpen) { setValue(''); setErr(null); } }, [isOpen]);
  const short = value.length < MIN_SECRET;
  const save = () => { setBusy(true); setErr(null);
    api.setPseudonymSecret(value).then(onDone).catch(e => setErr(String(e.message ?? e))).finally(() => setBusy(false)); };
  return (
    <Dialog isOpen={isOpen} onOpenChange={o => !o && onClose()} width={520} purpose="form" padding={5}>
      <VStack gap={4}>
        <DialogHeader title="Set your own secret" onOpenChange={o => !o && onClose()}
          subtitle="Paste the secret used on another machine to get the same aliases there." />
        <TextInput label="Secret" value={value} onChange={setValue}
          description={`At least ${MIN_SECRET} characters (${value.length} now).`}
          status={value && short ? {type: 'error', message: `At least ${MIN_SECRET} characters`} : undefined} />
        <Banner status="warning" collapsible={false} title="Every alias changes" description={SECRET_WARNING} />
        {err && <Banner status="error" collapsible={false} title="Not saved" description={err} />}
        <HStack gap={2} hAlign="end">
          <Button variant="ghost" label="Cancel" onClick={onClose} />
          <Button variant="primary" label="Save secret" isLoading={busy} isDisabled={short} onClick={save} />
        </HStack>
      </VStack>
    </Dialog>
  );
}
