import {
  DOCS_GUIDES,
  renderDocsHubPanel,
  resolveGuideIdFromHash
} from './components/docs-hub.js';

const GUIDE_TITLE_MAP = new Map(DOCS_GUIDES.map(g => [g.id, g.shortTitle]));

function updateDocumentTitle(guideId) {
  if (typeof document === 'undefined') return;
  if (guideId && guideId !== 'overview' && GUIDE_TITLE_MAP.has(guideId)) {
    document.title = `${GUIDE_TITLE_MAP.get(guideId)} · Security Scanner v2.8 Docs`;
  } else {
    document.title = 'Security Scanner v2.8 — Interactive Documentation & Video Guides';
  }
}

/**
 * Initializes the standalone /docs page and keeps hash navigation synchronized.
 */
export function initDocsStandalonePage() {
  if (typeof document === 'undefined') return null;
  const rootEl = document.getElementById('docs-standalone-root');
  if (!rootEl) return null;

  const currentHash = typeof window !== 'undefined' ? window.location.hash : '';
  const initialGuideId = resolveGuideIdFromHash(currentHash);

  const controller = renderDocsHubPanel(rootEl, {
    standalone: true,
    initialGuideId
  });
  updateDocumentTitle(initialGuideId);

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('hashchange', () => {
      const nextGuideId = resolveGuideIdFromHash(window.location.hash);
      controller?.setGuide?.(nextGuideId, { updateHash: false });
      updateDocumentTitle(nextGuideId);
    });
  }

  return controller;
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      initDocsStandalonePage();
    });
  } else {
    initDocsStandalonePage();
  }
}
