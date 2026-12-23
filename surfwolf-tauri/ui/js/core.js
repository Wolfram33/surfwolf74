// Gemeinsame Grundlage der Oberflaeche: Zustand, Aufrufe an den Browserkern,
// DOM-Helfer, Symbole und die zentrale Aktionsliste.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

/** Rueckgabe von call() bei einem Fehler. Befehle ohne Ergebnis liefern null, das ist kein Fehler. */
export const FAILED = Symbol('fehlgeschlagen');
const NOTICE_VISIBLE_MS = 6000;
/** Gezogener Favorit: die Kennung des Eintrags. */
export const BOOKMARK_DRAG_TYPE = 'application/x-surfwolf-bookmark';
/** Die aktuelle Seite, am Schloss-Symbol der Adressleiste angefasst: JSON mit title und url. */
export const PAGE_DRAG_TYPE = 'application/x-surfwolf-page';
const SVG_NS = 'http://www.w3.org/2000/svg';

export const store = {
  version: '',
  settings: {},
  bookmarks: [],
  blocked: [],
  accents: [],
  zoom: { min: 0.5, max: 2, step: 0.1 },
  retention: {},
  /** label -> { title, info, loading, canBack, canForward }; die Reihenfolge ist die Tab-Reihenfolge. */
  tabs: new Map(),
  activeLabel: null,
};

const ICONS = {
  plus: 'M12 5v14M5 12h14',
  back: 'M15 5l-7 7 7 7',
  forward: 'M9 5l7 7-7 7',
  reload: 'M19 12a7 7 0 1 1-2.1-5M19 4v4h-4',
  close: 'M6 6l12 12M18 6L6 18',
  home: 'M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6h-6v6H5a1 1 0 0 1-1-1z',
  star: 'M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.9-4.3-4.1 5.9-.8z',
  shield: 'M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6z',
  menu: 'M5 7h14M5 12h14M5 17h14',
  lock: 'M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z',
  warning: 'M12 4l9 16H3zM12 10v4M12 17.5v.5',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  edit: 'M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4',
  trash: 'M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13',
  more: 'M7 6l6 6-6 6M13 6l6 6-6 6',
  up: 'M12 19V5M6 11l6-6 6 6',
  down: 'M12 5v14M6 13l6 6 6-6',
  sort: 'M6 5v14M3 16l3 3 3-3M12 7h9M12 12h6M12 17h3',
  download: 'M12 4v11M7 11l5 5 5-5M5 20h14',
  upload: 'M12 16V5M7 9l5-5 5 5M5 20h14',
};

export function icon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('icon');
  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}

/** Erzeugt ein Element. `props`: class, text, title, hidden, attrs{}, data{}, on{ereignis: funktion}. */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  if (props.class) { node.className = props.class; }
  if (props.text !== undefined) { node.textContent = props.text; }
  if (props.title) { node.title = props.title; }
  if (props.hidden) { node.hidden = true; }
  for (const [name, value] of Object.entries(props.attrs ?? {})) { node.setAttribute(name, value); }
  for (const [name, value] of Object.entries(props.data ?? {})) { node.dataset[name] = value; }
  for (const [name, handler] of Object.entries(props.on ?? {})) { node.addEventListener(name, handler); }
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
}

/** Symbol-Knopf mit Hilfetext, der zugleich als Beschriftung fuer Screenreader dient. */
export function iconButton(name, title, onClick, extraClass = '') {
  return el('button', {
    class: `icon-button ${extraClass}`.trim(),
    title,
    attrs: { type: 'button', 'aria-label': title },
    on: { click: onClick },
  }, icon(name));
}

export function button(label, onClick, kind = '', iconName = null) {
  return el('button', {
    class: `button ${kind}`.trim(),
    attrs: { type: 'button' },
    on: { click: onClick },
  }, iconName ? icon(iconName) : null, el('span', { text: label }));
}

/** Runder Buchstabe als Erkennungszeichen; die Farbe ergibt sich aus dem Namen. */
export function avatar(host) {
  const name = (host || '?').replace(/^www\./, '');
  let hash = 0;
  for (const char of name) { hash = (hash * 31 + char.codePointAt(0)) % 360; }
  const node = el('span', { class: 'avatar', text: name.charAt(0) || '?', attrs: { 'aria-hidden': 'true' } });
  node.style.setProperty('--avatar-h', String(hash));
  return node;
}

export function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return '';
  }
}

// ---------- Meldungen ----------

let noticeTimer = null;

/** Kurze Meldung in der Statusleiste (wie "Seite geladen"). */
export function say(message) {
  invoke('status_show', { text: message, warn: false }).catch(() => { /* Statusleiste noch nicht bereit */ });
}

/** Fehlermeldung: gut sichtbar in der Werkzeugleiste und zusaetzlich in der Statusleiste. */
export function fail(message) {
  const box = document.getElementById('notice');
  box.textContent = message;
  box.title = message;
  box.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { box.hidden = true; }, NOTICE_VISIBLE_MS);
  invoke('status_show', { text: message, warn: true }).catch(() => { /* Statusleiste noch nicht bereit */ });
}

/** Ruft einen Befehl im Browserkern auf; Fehler erscheinen als Meldung. */
export async function call(command, args = {}) {
  try {
    return await invoke(command, args);
  } catch (error) {
    fail(typeof error === 'string' ? error : 'Die Aktion ist fehlgeschlagen.');
    return FAILED;
  }
}

export function onEvent(name, handler) {
  return listen(name, (event) => handler(event.payload));
}

// ---------- Zustandsaenderungen bekanntgeben ----------

const subscribers = new Map();

/** Themen: 'tabs', 'settings', 'bookmarks', 'blocked'. */
export function subscribe(topic, handler) {
  subscribers.set(topic, [...(subscribers.get(topic) ?? []), handler]);
}

export function publish(topic) {
  for (const handler of subscribers.get(topic) ?? []) { handler(); }
}

// ---------- Aktionen (Menues, Tastenkuerzel, Knoepfe nutzen dieselbe Liste) ----------

const actions = new Map();

export function registerActions(map) {
  for (const [name, handler] of Object.entries(map)) { actions.set(name, handler); }
}

export function runAction(name, arg) {
  const handler = actions.get(name);
  if (handler) {
    handler(arg ?? undefined);
  }
}

// ---------- Vollflaechige Anzeige (Ansichten und Dialoge) ----------

let overlayUsers = 0;

/** Die Oberflaeche ist sonst nur ein Streifen ueber der Webseite. Fuer Ansichten
    und Dialoge belegt sie das ganze Fenster; die Webseite ruht solange. */
export const overlay = {
  async acquire() {
    overlayUsers += 1;
    if (overlayUsers === 1) {
      document.body.classList.add('panel-open');
      await call('ui_set_panel', { open: true });
    }
  },
  async release() {
    overlayUsers = Math.max(0, overlayUsers - 1);
    if (overlayUsers === 0) {
      document.body.classList.remove('panel-open');
      await call('ui_set_panel', { open: false });
    }
  },
};

// ---------- Favoriten-Baum ----------

export function findNode(id, items = store.bookmarks) {
  for (const node of items) {
    if (node.id === id) { return node; }
    const found = node.type === 'folder' ? findNode(id, node.children) : null;
    if (found) { return found; }
  }
  return null;
}

/** Ordner, in dem ein Eintrag liegt; null fuer die oberste Ebene. */
export function findParentId(id, items = store.bookmarks, parentId = null) {
  for (const node of items) {
    if (node.id === id) { return parentId; }
    if (node.type === 'folder') {
      const found = findParentId(id, node.children, node.id);
      if (found !== undefined) { return found; }
    }
  }
  return undefined;
}

export function childrenOf(parentId) {
  return parentId === null ? store.bookmarks : (findNode(parentId)?.children ?? []);
}

/** Alle Eintraege flach, jeweils mit dem Pfad ihrer Ordner. */
export function flatten(items = store.bookmarks, path = []) {
  return items.flatMap((node) => (node.type === 'folder'
    ? [{ node, path }, ...flatten(node.children, [...path, node.title])]
    : [{ node, path }]));
}

export function findBookmarkByUrl(url) {
  return flatten().find((entry) => entry.node.type === 'bookmark' && entry.node.url === url)?.node ?? null;
}

/** Fuehrt einen Favoriten-Befehl aus und uebernimmt den neuen Baum. */
export async function changeBookmarks(command, args) {
  const items = await call(command, args);
  if (items === FAILED) { return false; }
  store.bookmarks = items;
  publish('bookmarks');
  return true;
}

export function showMenu(kind, id, x, y) {
  return call('menu_show', { kind, id: id ?? null, x, y });
}

/** Klappt die ziehbare Liste eines Favoriten-Ordners ('folder') oder des Leisten-Rests ('overflow') auf. */
export function showFolderList(kind, id, anchor) {
  const rect = anchor.getBoundingClientRect();
  return call('popup_show', { kind, id, x: rect.left, y: rect.bottom + 2 });
}

/** Oeffnet ein Menue direkt unter einem Element. */
export function showMenuBelow(kind, id, anchor) {
  const rect = anchor.getBoundingClientRect();
  return showMenu(kind, id, rect.left, rect.bottom + 2);
}
