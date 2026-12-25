import {useEffect, useRef, useState} from 'react';
import {HStack} from '@astryxdesign/core/HStack';
import {VStack} from '@astryxdesign/core/VStack';
import {Text} from '@astryxdesign/core/Text';
import {Card} from '@astryxdesign/core/Card';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Markdown} from '@astryxdesign/core/Markdown';
import {Outline, useOutlineFromMarkdown} from '@astryxdesign/core/Outline';
import {api, type DocContent, type DocPage} from './api';

/** Hash route of a docs page, optionally scrolled to one heading: #docs/<slug>/<heading-id>. */
export const docsHref = (slug: string, heading?: string) => `#docs/${slug}${heading ? `/${heading}` : ''}`;

export function parseDocsRoute(page: string): {slug: string | null; heading: string | null} {
  const [, slug, heading] = page.split('/');
  return {slug: slug || null, heading: heading || null};
}

export function Docs({route, pages}: {route: string; pages: DocPage[]}) {
  const {slug: wanted, heading} = parseDocsRoute(route);
  const slug = wanted ?? pages[0]?.slug ?? null;
  const [doc, setDoc] = useState<DocContent | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const top = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!slug) return;
    setErr(null);
    api.doc(slug).then(setDoc, e => { setDoc(null); setErr(String(e.message ?? e)); });
  }, [slug]);

  // After the page renders, jump to the requested heading (or the top when opening a new page).
  useEffect(() => {
    if (!doc || doc.slug !== slug) return;
    const target = heading ? document.getElementById(heading) : null;
    (target ?? top.current)?.scrollIntoView({block: 'start'});
  }, [doc, slug, heading]);

  const items = useOutlineFromMarkdown(doc?.markdown ?? '');
  const index = pages.findIndex(p => p.slug === slug);
  const prev = index > 0 ? pages[index - 1] : null;
  const next = index >= 0 && index < pages.length - 1 ? pages[index + 1] : null;

  if (err) return <Banner status="error" collapsible={false} title="Could not load this page" description={err} />;
  if (!doc || doc.slug !== slug) return <Spinner />;
  return (
    <HStack gap={8} vAlign="start">
      <VStack gap={6} ref={top} style={{flex: 1, minWidth: 0}}>
        <Text type="supporting" color="secondary">How it works · {pages[index]?.group} · {index + 1} of {pages.length}</Text>
        <Markdown contentWidth={760}>{doc.markdown}</Markdown>
        <HStack hAlign="between" gap={3} style={{maxWidth: 760}}>
          {prev ? <Button variant="secondary" label={`← ${prev.title}`} onClick={() => { window.location.hash = docsHref(prev.slug); }} /> : <span />}
          {next && <Button variant="secondary" label={`${next.title} →`} onClick={() => { window.location.hash = docsHref(next.slug); }} />}
        </HStack>
      </VStack>
      {items.length > 2 && (
        <div style={{position: 'sticky', top: 24, width: 260, flexShrink: 0}}>
          <Card>
            <Outline items={items.filter(i => i.level === 2)} label="On this page" density="compact"
              onNavigateEnd={id => window.history.replaceState(null, '', docsHref(doc.slug, id))} />
          </Card>
        </div>
      )}
    </HStack>
  );
}
