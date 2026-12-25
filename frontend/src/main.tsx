import '@astryxdesign/core/reset.css';
import '@astryxdesign/core/astryx.css';
import {useState} from 'react';
import {createRoot} from 'react-dom/client';
import {Theme} from '@astryxdesign/core/theme';
import {themes, defaultThemeSlug} from '../astryx-themes.js';
import {App} from './App';
import {saveAppearance, savedAppearance, type Appearance} from './Appearance';

function Root() {
  const [appearance, setAppearance] = useState(savedAppearance);
  const change = (a: Appearance) => { saveAppearance(a); setAppearance(a); };
  return (
    <Theme theme={(themes as any)[defaultThemeSlug]} mode={appearance}>
      <App appearance={appearance} onAppearance={change} />
    </Theme>
  );
}

createRoot(document.getElementById('root')!).render(<Root />);
