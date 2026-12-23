// Start der Oberflaeche: Zustand laden, Bereiche einrichten, Ereignisse des Browserkerns verteilen.

import { FAILED, call, fail, onEvent, publish, runAction, say, store } from './core.js';
import { applyTheme, initActions } from './actions.js';
import { initBookmarksBar } from './bookmarks-bar.js';
import { infoDialog, isDialogOpen } from './dialogs.js';
import { initBookmarkManager } from './panel-bookmarks.js';
import { initSettingsPanels } from './panel-settings.js';
import { closePanel, currentPanel } from './panels.js';
import { handleShortcut } from './shortcuts.js';
import { applyTabUpdate, initTabs, openTab } from './tabs.js';
import { initToolbar } from './toolbar.js';

const chrome = document.getElementById('chrome');

/** Meldet "Seite geladen", sobald der aktive Tab fertig ist (wie die bisherige Statusleiste). */
function handleTabUpdate(update) {
  const wasLoading = store.tabs.get(update.label)?.loading;
  applyTabUpdate(update);
  if (wasLoading && update.loading === false && update.label === store.activeLabel) { say('Seite geladen'); }
}

function bindGlobalInput() {
  document.addEventListener('keydown', (event) => {
    if (handleShortcut(event)) { return; }
    if (event.key === 'Escape' && currentPanel() && !isDialogOpen()) { closePanel(); }
  });
  // Das eingebaute Menue der WebView (Neu laden, Untersuchen) gehoert nicht in die eigene Oberflaeche.
  document.addEventListener('contextmenu', (event) => {
    if (!event.target.closest('input')) { event.preventDefault(); }
  });
  // Strg+Mausrad wuerde sonst die Oberflaeche selbst vergroessern.
  document.addEventListener('wheel', (event) => {
    if (event.ctrlKey) { event.preventDefault(); }
  }, { passive: false });
  // Die Hoehe des Kopfbereichs bestimmt, wo die Webseite beginnt.
  new ResizeObserver(() => call('ui_set_chrome_height', { height: chrome.offsetHeight })).observe(chrome);
}

async function start() {
  const init = await call('app_init');
  if (init === FAILED) { return; }
  Object.assign(store, {
    version: init.version,
    settings: init.settings,
    bookmarks: init.bookmarks,
    blocked: init.blocked,
    accents: init.accents,
    zoom: { min: init.zoom[0], max: init.zoom[1], step: init.zoom[2] },
    retention: init.retention,
  });
  applyTheme();
  initActions();
  initTabs();
  initToolbar();
  initBookmarksBar();
  initBookmarkManager();
  initSettingsPanels();
  bindGlobalInput();
  for (const topic of ['settings', 'bookmarks', 'blocked', 'tabs']) { publish(topic); }

  try {
    await onEvent('tab-updated', handleTabUpdate);
    await onEvent('ui-action', ({ action, arg }) => runAction(action, arg));
    await onEvent('notice', ({ message, isError }) => (isError ? fail(message) : say(message)));
  } catch {
    fail('Die Verbindung zum Browserkern ist fehlgeschlagen.');
    return;
  }
  if (init.startUrls.length) {
    for (const url of init.startUrls) { await openTab(url); }
  } else {
    await openTab();
  }
  if (init.notice) { infoDialog({ title: 'Hinweis zu den Favoriten', message: init.notice }); }
}

start();
