// Alle Aktionen der Oberflaeche an einer Stelle. Menues, Tastenkuerzel, Knoepfe
// und Meldungen aus Webseiten loesen sie ueber ihren Namen aus.

import { FAILED, call, changeBookmarks, fail, findBookmarkByUrl, findNode, publish, registerActions, say, store } from './core.js';
import { bookmarkDialog, confirmDialog, deleteBookmarkDialog, folderDialog } from './dialogs.js';
import { closePanel, openPanel } from './panels.js';
import { activeTab, closeOtherTabs, closeTab, cycleTab, duplicateTab, openTab, relabelTabs, reopenTab, selectTabNumber, tabCommand, tabTitle } from './tabs.js';
import { focusAddress, navigate, toggleStrict } from './toolbar.js';

const MANY_TABS = 12;
const SETTING_MESSAGES = {
  jsEnabled: ['JavaScript aktiviert', 'JavaScript deaktiviert'],
  darkMode: ['Dunkles Design aktiviert', 'Helles Design aktiviert'],
  invertColors: ['Webseiten-Farben invertiert', 'Webseiten-Farben normal'],
  strictMode: ['Strikter Schutz aktiv: privates Surfen, Tracker blockiert', 'Normaler Schutz aktiv'],
};

export function applyTheme() {
  document.documentElement.dataset.theme = store.settings.darkMode ? 'dark' : 'light';
  document.documentElement.dataset.accent = store.settings.accent;
}

async function updateSettings(patch) {
  const result = await call('settings_update', { patch });
  if (result === FAILED) { return; }
  store.settings = result.settings;
  applyTheme();
  relabelTabs(result.relabel);
  publish('settings');
  for (const [key, [on, off]] of Object.entries(SETTING_MESSAGES)) {
    if (key in patch) { say(store.settings[key] ? on : off); }
  }
  if ('zoom' in patch) { say(`Zoom: ${Math.round(store.settings.zoom * 100)} %`); }
  if ('homeUrl' in patch) { say(`Startseite: ${store.settings.homeUrl}`); }
}

function toggle(key) {
  return () => updateSettings({ [key]: !store.settings[key] });
}

function stepZoom(direction) {
  const { min, max, step } = store.zoom;
  const zoom = Math.round((store.settings.zoom + direction * step) * 10) / 10;
  return updateSettings({ zoom: Math.min(max, Math.max(min, zoom)) });
}

/** Aktuelle Seite als Favorit: neu anlegen oder, falls schon vorhanden, bearbeiten. */
function bookmarkPage(parentId) {
  const tab = activeTab();
  if (!tab?.info || !/^https?:/.test(tab.info.url)) {
    fail('Diese Seite lässt sich nicht als Favorit speichern.');
    return;
  }
  const existing = parentId === undefined ? findBookmarkByUrl(tab.info.url) : null;
  if (existing) {
    bookmarkDialog({ node: existing });
  } else {
    bookmarkDialog({ title: tabTitle(tab), url: tab.info.url, parentId: parentId ?? null, warning: tab.info.warning?.reason ?? null });
  }
}

async function openBookmark(id, inNewTab) {
  const node = findNode(id);
  if (node?.type !== 'bookmark') { return; }
  await closePanel();
  if (inNewTab || !store.activeLabel) {
    openTab(node.url);
  } else {
    navigate(node.url);
  }
}

async function openAllBookmarks(id) {
  const urls = (findNode(id)?.children ?? []).filter((node) => node.type === 'bookmark').map((node) => node.url);
  if (urls.length > MANY_TABS) {
    const confirmed = await confirmDialog({ title: 'Viele Tabs öffnen?', message: `Der Ordner enthält ${urls.length} Favoriten. Alle in eigenen Tabs öffnen?`, confirmLabel: 'Alle öffnen' });
    if (!confirmed) { return; }
  }
  for (const url of urls) { await openTab(url, { background: true }); }
}

/** Ordner aufloesen: Sein Inhalt rueckt an seine Stelle, eine Ebene hoeher. */
async function unpackFolder(node) {
  if (node.type !== 'folder') { return; }
  const confirmed = await confirmDialog({
    title: 'Ordner auflösen?',
    message: `Die ${node.children.length} Einträge aus „${node.title}“ rücken eine Ebene höher, an die Stelle des Ordners. Der Ordner selbst verschwindet; die Favoriten bleiben erhalten.`,
    confirmLabel: 'Auflösen',
  });
  if (confirmed && await changeBookmarks('bookmark_unpack', { id: node.id })) {
    say(`Ordner aufgelöst: ${node.title}`);
  }
}

async function setBlocked(command, host, message) {
  const list = await call(command, { domain: host });
  if (list === FAILED) { return; }
  store.blocked = list;
  publish('blocked');
  say(`${message}: ${host}`);
}

function viewSource(url) {
  const target = url ?? activeTab()?.info?.url ?? '';
  if (/^https?:/.test(target)) { openTab(`view-source:${target}`); }
}

async function newTab() {
  await closePanel();
  await openTab();
  focusAddress();
}

async function openUrl(url, background) {
  await closePanel();
  openTab(url, { background });
}

async function searchText(text) {
  await closePanel();
  const label = await call('tab_open', { input: text, background: false, search: true });
  if (label !== FAILED) {
    store.activeLabel = label;
    publish('tabs');
  }
}

function withNode(handler) {
  return (id) => {
    const node = findNode(id);
    if (node) { handler(node); }
  };
}

export function initActions() {
  registerActions({
    'update-settings': updateSettings,
    'new-tab': newTab,
    'close-tab': () => closeTab(),
    'reopen-tab': reopenTab,
    'next-tab': () => cycleTab(1),
    'prev-tab': () => cycleTab(-1),
    'tab-number': (number) => selectTabNumber(Number(number)),
    'tab-reload': (label) => tabCommand('reload', label),
    'tab-duplicate': duplicateTab,
    'tab-close': closeTab,
    'tab-close-others': closeOtherTabs,
    'open-tab': (url) => openUrl(url, false),
    'open-tab-background': (url) => openUrl(url, true),
    search: searchText,
    'focus-address': async () => { await closePanel(); focusAddress(); },
    reload: () => tabCommand('reload'),
    home: () => tabCommand('home'),
    print: () => tabCommand('print'),
    external: () => tabCommand('external'),
    devtools: () => tabCommand('devtools'),
    'view-source': viewSource,
    fullscreen: () => call('ui_toggle_fullscreen'),
    'zoom-in': () => stepZoom(1),
    'zoom-out': () => stepZoom(-1),
    'zoom-reset': () => updateSettings({ zoom: 1 }),
    'toggle-js': toggle('jsEnabled'),
    'toggle-dark': toggle('darkMode'),
    'toggle-invert': toggle('invertColors'),
    'toggle-bookmarks-bar': toggle('showBookmarksBar'),
    'toggle-strict': toggleStrict,
    'block-site': (host) => setBlocked('blocklist_add', host, 'Website gesperrt'),
    'unblock-site': (host) => setBlocked('blocklist_remove', host, 'Website entsperrt'),
    'bookmark-page': bookmarkPage,
    'bookmarks-manager': () => openPanel('bookmarks', { origin: document.getElementById('bookmark-star') }),
    'bm-open': (id) => openBookmark(id, false),
    'bm-open-tab': (id) => openBookmark(id, true),
    'bm-open-all': openAllBookmarks,
    'bm-edit': withNode((node) => bookmarkDialog({ node })),
    'bm-delete': withNode(deleteBookmarkDialog),
    'bm-unpack': withNode(unpackFolder),
    'folder-add': (parentId) => folderDialog({ parentId: parentId ?? null }),
    settings: () => openPanel('settings', { origin: document.getElementById('main-menu') }),
    blocklist: () => openPanel('settings', { origin: document.getElementById('main-menu'), section: 'blocklist' }),
    about: () => openPanel('settings', { origin: document.getElementById('main-menu'), section: 'about' }),
    shortcuts: () => openPanel('shortcuts', { origin: document.getElementById('main-menu') }),
  });
}
