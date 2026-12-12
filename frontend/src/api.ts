// Typed client for the local backend. Everything stays on 127.0.0.1.
export type Tier = 'P1' | 'P2' | 'P3';

export type Case = {
  id: string; tenant: string; entity: string; category: string; threat: string; inbound: boolean;
  tier: Tier; score: number; reason: string; log_count: number; days: number; top_severity: string;
  actions: string[]; first_ts: string; last_ts: string; mitre: string; mitre_name: string;
};
export type CaseDetail = Case & {
  evidence: Record<string, string | null>[];
  timeline: Record<string, number>;
  iocs: {type: 'domain' | 'ip' | 'hash'; value: string}[];
  playbook: string[];
};
export type Group = {entity: string; cases: Case[]; max_score: number; log_count: number; tiers: Tier[]; categories: string[]};
export type Overview = {
  tenant: string; logs: number; period: [string | null, string | null];
  cases: Record<Tier, number>; tier_logs: Record<Tier, number>;
  daily: ({day: string} & Record<Tier, number>)[];
  top_entities: {entity: string; logs: number}[];
};
export type TenantInfo = {tenant: string; logs: number; first_ts: string; last_ts: string};
export type ImportRow = {id: number; tenant: string; filename: string; imported_at: string; rows: number; duplicates: number; first_ts: string; last_ts: string};
export type ImportResult = ImportRow & {missing_columns: string[]};

async function get<T>(path: string, params: Record<string, string | undefined> = {}): Promise<T> {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v) as [string, string][]);
  const res = await fetch(`/api/${path}${qs.size ? `?${qs}` : ''}`);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail ?? res.statusText);
  return res.json();
}

export const api = {
  tenants: () => get<TenantInfo[]>('tenants'),
  savedTenants: () => get<string[]>('tenants/saved'),
  imports: () => get<ImportRow[]>('imports'),
  overview: (tenant: string) => get<Overview>('overview', {tenant}),
  queue: (tenant: string, tier?: string, q?: string) => get<Group[]>('queue', {tenant, tier, q}),
  caseDetail: (id: string) => get<CaseDetail>(`cases/${encodeURIComponent(id)}`),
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
