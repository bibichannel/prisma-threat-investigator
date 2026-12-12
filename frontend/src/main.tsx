import '@astryxdesign/core/reset.css';
import '@astryxdesign/core/astryx.css';
import {createRoot} from 'react-dom/client';
import {Theme} from '@astryxdesign/core/theme';
import {themes, defaultThemeSlug} from '../astryx-themes.js';
import {App} from './App';
createRoot(document.getElementById('root')!).render(
  <Theme theme={(themes as any)[defaultThemeSlug]}><App /></Theme>,
);
