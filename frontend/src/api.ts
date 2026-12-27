// Typed client for the local backend. Everything stays on 127.0.0.1.
export type Tier = 'P1' | 'P2' | 'P3';

export type Case = {
  id: string; tenant: string; entity: string; category: string; threat: string; inbound: boolean;
  tier: Tier; score: number; reason: string; log_count: number; days: number; top_severity: string;
  actions: string[]; first_ts: string; last_ts: string; mitre: string; mitre_name: string;
  status: Status; new_since_verdict: number; recurring: boolean; followup_action: Action;
  lookalike?: Lookalike | null;
};
/** A closed case that an open case shares two or more signals with: false positive or benign ("not_a_threat",
 * offered as a one-click close) or a resolved true positive ("threat", flagged and raised to P1). */
export type Lookalike = {id: string; status: Status; kind: 'not_a_threat' | 'threat'; note: string | null; shared: string[];
  /** The look-alike in between, when the case shares its signals with that one and not with `id` itself. */
  via: string | null;
  /** The note to close the open case with; null for a threat. */
  close_note: string | null};
export type Status = 'new' | 'investigating' | 'tp_resolved' | 'benign' | 'false_positive' | 'risk_accepted';
/** What the case keeps from its latest accepted or edited AI run; `applied` is false for follow-ups on hosts and
 * users, which have no row in the follow-up table (the Excel report's Follow-up column). */
export type AiResult = {run: number; kind: 'accepted' | 'edited'; at: string | null;
  followups: {kind: string; value: string; action: Action; why: string; applied: boolean}[]; open_questions: string[]};
export type CaseEvent = {at: string; status: Status | null; note: string | null; by: string | null; ai_run: number | null};
export type FlowNode = {name: string; column: number; kind?: 'allowed' | 'sinkhole' | 'blocked'; locations?: string[];
  ioc?: {type: string; value: string}};
export type Flow = {columns: string[]; nodes: FlowNode[]; links: {source: number; target: number; value: number}[];
  rules: {name: string; logs: number}[]; total: number};
export type DomainSummary = {distinct: number; base_distinct: number; top: {domain: string; hosts: number; logs: number}[]};
export type Evidence = Record<string, string | null> & {flow?: string[]};
/** Follow-up action of an indicator, strongest first (backend/pti/followup.py ACTIONS). */
export const ACTIONS = ['Block', 'Clean host', 'Investigate', 'Further review', 'Tune policy', 'No action'] as const;
export type Action = typeof ACTIONS[number];
export type FollowupRow = {type: IocType; target: string; action: Action; suggested: Action; overridden: boolean;
  /** the AI run whose accepted proposal set this action, null when the tool or the analyst set it */
  ai_run: number | null;
  already_blocked: boolean; allowed_logs: number; logs: number; reason: string;
  still_allowed: {since: string; logs: number} | null};
export type CaseDetail = Case & {
  followup: {action: Action; rows: FollowupRow[]};
  evidence: Evidence[];
  flow: Flow;
  domains: DomainSummary;
  timeline: Record<string, number>;
  iocs: Ioc[];
  playbook: string[];
  related: RelatedCase[];
  packets: Packet[];
  events: CaseEvent[];
  ai_result: AiResult | null;
};
export type IocType = 'domain' | 'ip' | 'hash' | 'url' | 'command' | 'user_agent';
export type Verdict = 'malicious' | 'suspicious' | 'harmless' | 'unknown';
export type SourceResult = {source: string; label: string; verdict: Verdict | null; summary: string | null; link: string | null; error: string | null; fetched_at: string | null};
export type Enrichment = {verdict: Verdict; flagged_by: string[]; checked_at: string | null; sources: SourceResult[]};
export type Ioc = {type: IocType; value: string; shareable?: boolean; enrichment?: Enrichment | null;
  logs?: number; subdomains?: number; examples?: string[]};
export type EnrichSource = {name: string; label: string; types: string[]; key: string | null; key_required: boolean; signup: string; usable: boolean};
export type TlsMode = 'system' | 'ca_bundle' | 'off';
export type TlsSettings = {mode: TlsMode; ca_bundle: string | null; from_env: boolean; warning: string | null; error: string | null};
export type EnrichSettings = {sources: EnrichSource[]; keys: Record<string, boolean>; internal_suffixes: string[]; customer_networks: string[]; auto_enrich: boolean; tls: TlsSettings};
export type EnrichStatus = {running: boolean; tenant: string | null; done: number; total: number; errors: Record<string, string>; finished_at: string | null;
  verified: boolean | null; tls_warning: string | null; unverified_runs: {tenant: string; started_at: string}[]};
export type Packet = {
  time: string; session_id: string | null; error?: string; captured_at?: string | null;
  ip?: {version: number; src: string; dst: string; ttl: number; protocol: string};
  transport?: {protocol: string; src_port?: number; dst_port?: number; flags?: string[]};
  payload_length?: number; payload_text?: string; payload_hex?: string;
  http?: {method: string; path: string; host: string | null; user_agent: string | null} | null;
  iocs?: Ioc[];
};
/** AI investigation (backend/pti/ai.py). */
export type AiModel = {name: string; input: number; output: number; cache_write?: number; cache_read?: number};
export type AiSettings = {base_url: string; env_base_url: string | null; token_set: boolean; token_from_env: boolean;
  custom_header_names: string[]; custom_headers_from_env: boolean;
  claude_code_settings: boolean; claude_code_models: string[]; claude_code_tls_off: boolean;
  auth_header: 'bearer' | 'x-api-key'; models: AiModel[]; monthly_budget_usd: number; token_cap_per_run: number;
  web_search: AiWebSearch; web_search_options: AiWebSearch[]; searxng_url: string;
  search_model: string};
export type AiWebSearch = 'gateway' | 'ddgs' | 'searxng' | 'none';
export type AiModelUsage = {model: string; runs: number; tokens: number; input_tokens: number; output_tokens: number;
  cache_write_tokens: number; cache_read_tokens: number; cost: number;
  /** Decisions on the runs that ended with a proposal; rates are null without proposals. */
  proposals: number; accepted: number; edited: number; rejected: number; undecided: number;
  accepted_rate: number | null; edited_rate: number | null; rejected_rate: number | null; undecided_rate: number | null};
export type AiMonthUsage = {month: string; label: string; current: boolean; budget_usd: number; spent_usd: number;
  over_budget: boolean; token_cap_per_run: number; runs: number; tokens: number; by_model: AiModelUsage[]};
export type AiConnectionTest = {ok: boolean; models: {name: string; ok: boolean; error: string | null}[]};
export type AiSearchTest = {ok: boolean; model: string | null; count: number; titles: string[]; answer: string;
  error: string | null};
/** waiting and skipped (never started) only occur for runs of a batch, see AiBatch. */
export type AiRunStatus = 'waiting' | 'running' | 'done' | 'failed' | 'cancelled' | 'stopped' | 'skipped';
export type AiUsage = {input_tokens: number; output_tokens: number; cache_write_tokens: number; cache_read_tokens: number};
export type AiFollowup = {kind: string; value: string; action: Action; why: string};
export type AiProposal = {verdict: Status; confidence: number; priority: Tier; reasoning: string;
  sources: {title: string; url: string}[]; followups: AiFollowup[]; open_questions: string[]};
export type AiToolCall = {name: string; input: Record<string, unknown>; input_real: Record<string, unknown>;
  summary: string; is_error: boolean; ms?: number | null; server?: boolean; results?: {title: string; url: string}[]};
export type AiRunSummary = {id: number; case_id: string; model: string; status: AiRunStatus; error: string | null;
  started_at: string | null; finished_at: string | null; duration_s: number | null; started_by: string | null;
  usage: AiUsage; price: {input: number; output: number}; cost: number; tool_call_count: number; verdict: Status | null;
  decision: AiDecision | null; web_searches: number;
  search: {model: string; usage: AiUsage; cost: number} | null};
export type AiRun = AiRunSummary & {tool_calls: AiToolCall[]; proposal: AiProposal | null; proposal_sent: AiProposal | null;
  case_changed: boolean; warnings: string[]};
/** A proposal that waits for a decision; accept_together: benign or false positive, on a case that did not change. */
export type AiPending = Omit<AiRun, 'tool_calls' | 'proposal'> & {proposal: AiProposal; accept_together: boolean};
/** What investigating a selection of cases comes to (backend/pti/ai_batch.py). */
export type AiBatchPlan = {investigate: string[]; similar: {case_id: string; like: string}[];
  left_out: {case_id: string; reason: string}[]; estimate: {cost: number; runs: number} | null; budget_left: number; at_once: number};
/** The latest batch of a tenant. */
export type AiBatch = {id: number; total: number; done: number; running: number; waiting: number; skipped: number; failed: number;
  active: boolean; cost: number; problems: {case_id: string; status: AiRunStatus; reason: string}[]};
type AiFollowupSet = {kind: string; value: string; action: Action};
export type AiEdits = {verdict?: Status; note?: string; followups?: AiFollowupSet[]};
/** The analyst's decision on a proposal; edits is the diff of an edited one. */
export type AiDecision = {kind: 'accepted' | 'edited' | 'rejected'; at: string; by: string; reason: string | null;
  edits: {verdict?: {from: string; to: string}; note?: {from: string; to: string};
    followups?: {value: string; from: Action | null; to: Action | null}[]} | null;
  applied: {status: Status; note: string | null; followups: AiFollowupSet[]; skipped: AiFollowupSet[]} | null};
export type SpecialIoc = Ioc & {hosts: number; logs: number; tier: Tier; source: string};
export type Impact = {
  compromised_hosts: number; high_allowed: number; high_blocked: number;
  inbound_target_count: number; inbound_source_count: number;
  inbound_targets: {target: string; attackers: number; logs: number; top_threat: string; allowed: number}[];
  severity_action: {severity: string; action: string; logs: number}[];
  mitre: {technique: string; name: string; cases: number; logs: number}[];
  special_iocs: SpecialIoc[];
};
export type Group = {entity: string; cases: Case[]; max_score: number; log_count: number; tiers: Tier[]; categories: string[]};
export type Overview = {
  tenant: string; logs: number; period: [string | null, string | null];
  cases: Record<Tier, number>; tier_logs: Record<Tier, number>;
  daily: ({day: string} & Record<Tier, number>)[];
  top_entities: {entity: string; logs: number}[];
  impact: Impact;
  months: MonthRow[];
};
export type MonthRow = {month: string; logs: number; high_allowed: number; new_cases: number; active_cases: Record<Tier, number>};
export type Gap = {
  id: string; severity: 'High' | 'Medium' | 'Low'; title: string; evidence: string; recommendation: string;
  logs: number; users: number; share: number; rules: string[]; categories: string[]; case_ids: string[]; indicators?: string[];
  locations?: {threat: string; allowed_at: string[]; blocked_at: string[]; allowed_logs: number}[];
  effort: 'Low' | 'Medium' | 'High'; reduction: Reduction;
};
export type Reduction = {events: number; allowed: number; high_allowed: number; cases: number};
/** Insights: a month against the months before it (backend/pti/months.py). Arrays follow `months`; null = not compared. */
export type MonthState = {month: string; state: 'ok' | 'missing' | 'incomplete'};
export type Measure = {id: string; label: string; values: (number | null)[]; change: number | null; note: string | null};
export type Tracked = {kind: 'user' | 'domain' | 'threat'; name: string; what: string; tier: Tier; counts: (number | null)[];
  status: 'new' | 'back' | 'every' | 'repeat' | 'gone' | 'not_yet' | null; streak: number};
export type Fix = Gap & {fix: string; months_open: number};
export type PlaceRow = {name: string; now: number; before: number | null};
export type MonthView = {month: string; months: MonthState[]; days: number | null; noise: number; measures: Measure[];
  track: {rows: Tracked[]; totals: Partial<Record<Tracked['kind'], number>>};
  fixes: Fix[]; locations: PlaceRow[]; countries: PlaceRow[]};
export type LocationRow = {location: string; logs: number; users: number; high_allowed: number; high_blocked: number; allowed_pct: number; cases: {P1: number; P2: number}};
export type Triage = {
  open: Record<Tier, {new: number; investigating: number}>;
  oldest_open: {id: string; entity: string; threat: string; tier: Tier; status: Status; logs: number; score: number; opened_at: string | null; age_days: number | null}[];
  open_p1_p2: number; new_last_import: number; decided: number; decided_pct: number; p1_p2_total: number;
};
export type Report = {
  id: number; tenant: string; date_from: string; date_to: string; location: string | null; created_at: string; updated_at: string;
  title: string; narrative: string; gap_ids: string[]; edits: ReportEdits;
};
export type Placement = 'word' | 'excel';
export type FindingTexts = Partial<Record<'title' | 'what' | 'meaning' | 'action' | 'done', string>>;
/** What the analyst changed on the findings of a draft; keys are finding keys, except splits (case id -> split id). */
export type ReportEdits = {
  texts?: Record<string, FindingTexts>; placement?: Record<string, Placement>;
  merged?: Record<string, string>; splits?: Record<string, string>;
};
export type FindingCase = {id: string; entity: string; threat: string; tier: Tier; status: Status; logs: number; allowed: number};
export type Finding = {
  id: string; key: string; kind: 'user' | 'domain' | 'gap' | 'outbound' | 'category' | 'split'; gap: string | null;
  title: string; what: string; meaning: string; priority: Tier; state: 'action' | 'policy' | 'review' | 'closed'; state_label: string;
  placement: Placement; edited: boolean; case_ids: string[]; open_cases: number; users: number; targets: number;
  logs: number; allowed: number; unit: string; cases: FindingCase[];
  actions: {id: string; text: string; done: string; priority: Tier; gaps: string[]}[];
};
export type FindingReview = {
  findings: Finding[]; coverage: {cases: number; high_p3: number; findings: number};
  warnings: {kind: 'contradiction' | 'no_verdict' | 'partial_month'; finding: string | null; case_ids: string[]; text: string}[];
};
export type AllowSignal = 'threat' | 'category' | 'user' | 'domain' | 'url' | 'ip' | 'hash';
export type AllowRule = {id: number; conditions: Partial<Record<AllowSignal, string>>; note: string; created_at: string; created_by: string | null};
export type AllowPreview = {conditions: Partial<Record<AllowSignal, string>>; closes: number; cases: {id: string; entity: string; threat: string; tier: Tier; status: Status}[]};
export type Outcome = 'allowed' | 'sinkhole' | 'blocked';
export type Topology = {
  cases: {id: string; entity: string; tier: Tier; status: Status; inbound: boolean; threat: string; self: boolean}[];
  threats: {threat: string; category: string; mitre: string; mitre_name: string}[];
  indicators: (Ioc & {cases: number; allowed: number; stopped: number; allowed_by: string[]})[];
  case_threat: {case: string; threat: string; outcome: Outcome; logs: number}[];
  threat_indicator: {threat: string; indicator: string; logs: number}[];
  let_through: {case: string; entity: string; indicator: string; logs: number; rules: string[]}[];
};
export type RelatedCase = {id: string; entity: string; threat: string; tier: Tier; status: Status; actions: string[]; shared: string[]};
export type SearchResult = {
  query: string; kind: 'ip' | 'domain' | 'hash' | 'case' | 'text'; total_logs: number;
  logs: (Record<string, string | null> & {case_id: string})[]; cases: Case[];
};
export type TenantInfo = {tenant: string; logs: number; first_ts: string; last_ts: string};
export type ImportRow = {id: number; tenant: string; filename: string; imported_at: string; rows: number; duplicates: number; expired: number | null; first_ts: string; last_ts: string};
export type ImportResult = ImportRow & {missing_columns: string[]};

async function get<T>(path: string, params: Record<string, string | undefined> = {}): Promise<T> {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v) as [string, string][]);
  const res = await fetch(`/api/${path}${qs.size ? `?${qs}` : ''}`);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail ?? res.statusText);
  return res.json();
}

async function post<T>(path: string, body: unknown): Promise<T> {
  return send<T>('POST', path, body);
}

async function send<T>(method: string, path: string, body: unknown): Promise<T> {
  const res = await fetch(`/api/${path}`, {method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail ?? res.statusText);
  return res.json();
}

/** Months a tenant's raw logs are kept; 0 keeps everything. `deletes`: logs each period would delete now. */
export type RetentionSettings = {periods: number[]; default: number;
  tenants: {tenant: string; months: number; logs: number; oldest: string | null; newest: string | null; deletes: Record<string, number>}[]};

export type DocPage = {slug: string; group: string; title: string; summary: string};
export type DocContent = {slug: string; title: string; markdown: string};

export const api = {
  docs: () => get<DocPage[]>('docs'),
  doc: (slug: string) => get<DocContent>(`docs/${encodeURIComponent(slug)}`),
  tenants: () => get<TenantInfo[]>('tenants'),
  savedTenants: () => get<string[]>('tenants/saved'),
  imports: () => get<ImportRow[]>('imports'),
  overview: (tenant: string) => get<Overview>('overview', {tenant}),
  queue: (tenant: string, tier?: string, q?: string, status?: string,
    f: {category?: string; action?: string; group_by?: string; lookalike?: string; ai_proposal?: string} = {}) =>
    get<Group[]>('queue', {tenant, tier, q, status, ...f}),
  lookalikes: (tenant: string) => get<{case_id: string; like: Lookalike}[]>('lookalikes', {tenant}),
  allowlist: (tenant: string) => get<AllowRule[]>('allowlist', {tenant}),
  allowPreview: (tenant: string, conditions: AllowRule['conditions']) => post<AllowPreview>('allowlist/preview', {tenant, conditions}),
  allow: (tenant: string, conditions: AllowRule['conditions'], note: string) =>
    post<AllowRule & {closed: number}>('allowlist', {tenant, conditions, note}),
  async removeAllow(id: number): Promise<void> {
    const res = await fetch(`/api/allowlist/${id}`, {method: 'DELETE'});
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail ?? res.statusText);
  },
  setStatus: (id: string, status: Status | null, note: string | null) =>
    post<CaseDetail>(`cases/${encodeURIComponent(id)}/status`, {status, note}),
  bulkStatus: (ids: string[], status: Status, note: string | null) => post<{updated: number}>('cases/status', {ids, status, note}),
  setFollowup: (id: string, type: string, target: string, action: Action | null) =>
    send<CaseDetail>('PUT', `cases/${encodeURIComponent(id)}/followup`, {type, target, action}),
  caseDetail: (id: string) => get<CaseDetail>(`cases/${encodeURIComponent(id)}`),
  caseTopology: (id: string) => get<Topology>(`cases/${encodeURIComponent(id)}/topology`),
  search: (p: {q: string; tenant?: string; tier?: string; action?: string; date_from?: string; date_to?: string}) =>
    get<SearchResult>('search', p),
  enrichCase: (id: string, force = false) => post<CaseDetail>(`cases/${encodeURIComponent(id)}/enrich?force=${force}`, {}),
  enrichSettings: () => get<EnrichSettings>('settings/enrichment'),
  saveEnrichSettings: (body: {keys?: Record<string, string>; internal_suffixes?: string[]; customer_networks?: string[]; auto_enrich?: boolean; tls?: {mode: TlsMode; ca_bundle?: string | null}}) =>
    send<EnrichSettings>('PUT', 'settings/enrichment', body),
  retention: () => get<RetentionSettings>('settings/retention'),
  saveRetention: (periods: Record<string, number>, confirm_delete: boolean) =>
    send<RetentionSettings>('PUT', 'settings/retention', {periods, confirm_delete}),
  pseudonymSecret: () => get<{secret: string}>('settings/pseudonymization'),
  setPseudonymSecret: (secret: string) => send<{secret: string}>('PUT', 'settings/pseudonymization', {secret}),
  generatePseudonymSecret: () => post<{secret: string}>('settings/pseudonymization/generate', {}),
  aiSettings: () => get<AiSettings>('settings/ai'),
  saveAiSettings: (body: {base_url?: string; token?: string; auth_header?: string; models?: AiModel[];
    monthly_budget_usd?: number; token_cap_per_run?: number; web_search?: AiWebSearch; searxng_url?: string;
    custom_headers?: string; search_model?: string}) => send<AiSettings>('PUT', 'settings/ai', body),
  aiUsage: (month?: string) => get<AiMonthUsage>('ai/usage', month ? {month} : undefined),
  testAi: () => post<AiConnectionTest>('settings/ai/test', {}),
  testAiSearch: (query: string) => post<AiSearchTest>('settings/ai/test-search', {query}),
  aiRuns: (caseId: string) => get<AiRunSummary[]>(`cases/${encodeURIComponent(caseId)}/ai/runs`),
  startAiRun: (caseId: string, model: string) => post<AiRun>(`cases/${encodeURIComponent(caseId)}/ai/runs`, {model}),
  aiRun: (id: number) => get<AiRun>(`ai/runs/${id}`),
  cancelAiRun: (id: number) => post<AiRun>(`ai/runs/${id}/cancel`, {}),
  decideAiRun: (id: number, body: {decision: 'accept' | 'edit' | 'reject'; reason?: string; edits?: AiEdits; confirm?: boolean}) =>
    post<AiRun>(`ai/runs/${id}/decision`, body),
  aiProposals: (tenant: string) => get<AiPending[]>('ai/proposals', {tenant}),
  acceptAiProposals: (runs: number[]) =>
    post<{accepted: number[]; skipped: {run: number; case_id: string | null; reason: string}[]}>('ai/proposals/accept', {runs}),
  aiBatch: (tenant: string) => get<AiBatch | null>('ai/batches/latest', {tenant}),
  previewAiBatch: (case_ids: string[], model: string, include_similar: boolean) =>
    post<AiBatchPlan>('ai/batches/preview', {case_ids, model, include_similar}),
  startAiBatch: (case_ids: string[], model: string, include_similar: boolean) =>
    post<AiBatch>('ai/batches', {case_ids, model, include_similar}),
  cancelAiBatch: (id: number) => post<AiBatch>(`ai/batches/${id}/cancel`, {}),
  enrichRun: (tenant: string) => post<EnrichStatus>('enrich/run', {tenant}),
  enrichStatus: () => get<EnrichStatus>('enrich/status'),
  months: (tenant: string, month: string, months: number, location?: string) => get<MonthView>('months', {tenant, month, months: String(months), location}),
  gaps: (tenant: string, date_from?: string, date_to?: string, location?: string) => get<Gap[]>('gaps', {tenant, date_from, date_to, location}),
  cases: (tenant: string, date_from?: string, date_to?: string, location?: string) => get<Case[]>('cases', {tenant, date_from, date_to, location}),
  locations: (tenant: string, date_from?: string, date_to?: string) => get<LocationRow[]>('locations', {tenant, date_from, date_to}),
  triage: (tenant: string) => get<Triage>('triage', {tenant}),
  reports: (tenant: string) => get<Report[]>('reports', {tenant}),
  newReport: (tenant: string, month: string, location?: string | null) => post<Report>('reports', {tenant, month, location: location || null}),
  saveReport: (id: number, changes: Partial<Report>) => send<Report>('PUT', `reports/${id}`, changes),
  reportFindings: (id: number) => get<FindingReview>(`reports/${id}/findings`),
  reportUrl: (id: number, kind: 'docx' | 'xlsx', anonymize = false) => `/api/reports/${id}/${kind}${anonymize ? '?anonymize=true' : ''}`,
  aiExportUrl: (month?: string, model?: string) => {
    const q = new URLSearchParams({...(month ? {month} : {}), ...(model ? {model} : {})}).toString();
    return `/api/ai/runs/export${q ? `?${q}` : ''}`;
  },
  pcapUrl: (id: string) => `/api/cases/${encodeURIComponent(id)}/packets.pcap`,
  async upload(tenant: string, file: File): Promise<ImportResult> {
    const body = new FormData();
    body.append('tenant', tenant);
    body.append('file', file);
    const res = await fetch('/api/imports', {method: 'POST', body});
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail ?? res.statusText);
    return res.json();
  },
};

export const fmt = (n: number) => n.toLocaleString('en-US');
export const day = (iso?: string | null) => (iso ? iso.slice(0, 16).replace('T', ' ') : '—');
