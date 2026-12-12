import {useEffect, useState} from 'react';
import {AppShell} from '@astryxdesign/core/AppShell';
import {SideNav, SideNavHeading, SideNavItem, SideNavSection} from '@astryxdesign/core/SideNav';
import {Selector} from '@astryxdesign/core/Selector';
import {VStack} from '@astryxdesign/core/VStack';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Button} from '@astryxdesign/core/Button';
import {ArrowUpTrayIcon, ChartBarIcon, Cog6ToothIcon, DocumentTextIcon, HomeIcon, QueueListIcon, MagnifyingGlassIcon} from '@heroicons/react/24/outline';
import {api, type TenantInfo} from './api';
import {Imports, Overview, Queue} from './pages';
import {Search} from './Search';
import {Insights} from './Insights';
import {Reports} from './Reports';
import {Settings} from './Settings';

const pageFromHash = () => window.location.hash.replace(/^#/, '') || 'overview';

export function App() {
  const [page, setPage] = useState(pageFromHash());
  const [tenants, setTenants] = useState<TenantInfo[]>([]);
  const [tenant, setTenant] = useState<string | null>(localStorage.getItem('pti.tenant'));
  const refreshTenants = () => api.tenants().then(ts => {
    setTenants(ts);
    setTenant(cur => (cur && ts.some(t => t.tenant === cur) ? cur : ts[0]?.tenant ?? null));
  });
  useEffect(() => { refreshTenants(); }, []);
  useEffect(() => { if (tenant) localStorage.setItem('pti.tenant', tenant); }, [tenant]);
  useEffect(() => {
    const h = () => setPage(pageFromHash());
    window.addEventListener('hashchange', h);
    return () => window.removeEventListener('hashchange', h);
  }, []);
  const go = (p: string) => { window.location.hash = p; };

  const nav = (
    <SideNav header={<SideNavHeading heading="Threat Investigator" subheading="Prisma Access" />}
      topContent={tenants.length > 0 ? (
        <Selector label="Tenant" value={tenant} onChange={setTenant} options={tenants.map(t => t.tenant)} />
      ) : undefined}>
      <SideNavSection title="Investigate">
        <SideNavItem label="Overview" icon={HomeIcon} isSelected={page === 'overview'} onClick={() => go('overview')} />
        <SideNavItem label="Case queue" icon={QueueListIcon} isSelected={page === 'queue'} onClick={() => go('queue')} />
        <SideNavItem label="Search" icon={MagnifyingGlassIcon} isSelected={page === 'search'} onClick={() => go('search')} />
        <SideNavItem label="Insights" icon={ChartBarIcon} isSelected={page === 'insights'} onClick={() => go('insights')} />
        <SideNavItem label="Reports" icon={DocumentTextIcon} isSelected={page === 'reports'} onClick={() => go('reports')} />
      </SideNavSection>
      <SideNavSection title="Data">
        <SideNavItem label="Import logs" icon={ArrowUpTrayIcon} isSelected={page === 'imports'} onClick={() => go('imports')} />
        <SideNavItem label="Settings" icon={Cog6ToothIcon} isSelected={page === 'settings'} onClick={() => go('settings')} />
      </SideNavSection>
    </SideNav>
  );

  const needsData = page !== 'imports' && page !== 'settings' && !tenant;
  return (
    <AppShell sideNav={nav} contentPadding={8}>
      <VStack gap={0} paddingBlockEnd={10}>
        {needsData && (
          <EmptyState title="No data yet" description="Import an export from Strata Logging Service to get started."
            actions={<Button variant="primary" label="Import logs" onClick={() => go('imports')} />} />
        )}
        {!needsData && page === 'overview' && <Overview tenant={tenant!} go={go} />}
        {!needsData && page === 'queue' && <Queue key={tenant} tenant={tenant!} />}
        {!needsData && page === 'reports' && <Reports key={tenant} tenant={tenant!} />}
        {!needsData && page === 'insights' && <Insights key={tenant} tenant={tenant!} />}
        {!needsData && page === 'search' && <Search tenants={tenants.map(t => t.tenant)} />}
        {page === 'settings' && <Settings tenant={tenant} />}
        {page === 'imports' && <Imports onImported={t => { refreshTenants().then(() => setTenant(t)); }} />}
      </VStack>
    </AppShell>
  );
}
