// Aufklappliste eines Favoriten-Ordners. Eintraege lassen sich anklicken oder
// anfassen und auf die Favoritenleiste bzw. in einen ihrer Ordner ziehen.

import { BOOKMARK_DRAG_TYPE, avatar, el, hostOf, icon } from './core.js';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const list = document.getElementById('menu-list');
/** Geoeffnete Unterordner, vom obersten bis zum aktuellen; leer = angeforderter Ordner. */
let path = [];

function open(item, inNewTab) {
  invoke('popup_action', { action: inNewTab ? 'bm-open-tab' : 'bm-open', arg: item.id }).catch(() => { /* Liste wurde bereits geschlossen */ });
}

function row(item) {
  const isFolder = !item.url;
  const node = el('button', {
    class: 'menu-row',
    title: isFolder ? `Ordner: ${item.title}` : `${item.title}\n${item.url}`,
    attrs: { type: 'button', draggable: 'true' },
    on: {
      click: (event) => (isFolder ? showFolder([...path, item.id]) : open(item, event.ctrlKey)),
      auxclick: (event) => { if (event.button === 1 && !isFolder) { open(item, true); } },
      dragstart: (event) => {
        event.dataTransfer.setData(BOOKMARK_DRAG_TYPE, item.id);
        event.dataTransfer.effectAllowed = 'move';
        node.classList.add('menu-row--dragging');
      },
      // Nach dem Ablegen hat sich der Ordner geaendert; die Liste schliesst sich.
      dragend: () => invoke('popup_hide').catch(() => { /* bereits geschlossen */ }),
    },
  }, isFolder ? icon('folder') : avatar(hostOf(item.url)), el('span', { text: item.title }));
  if (isFolder) {
    const chevron = icon('forward');
    chevron.classList.add('menu-chevron');
    node.append(chevron);
  }
  return node;
}

function backRow(title) {
  return el('button', {
    class: 'menu-row menu-row--back',
    attrs: { type: 'button' },
    on: { click: () => showFolder(path.slice(0, -1)) },
  }, icon('back'), el('span', { text: title }));
}

async function showFolder(newPath) {
  let data;
  try {
    data = await invoke('popup_data', { id: newPath.at(-1) ?? null });
  } catch {
    list.replaceChildren(el('p', { class: 'menu-empty', text: 'Dieser Ordner existiert nicht mehr.' }));
    return;
  }
  path = newPath;
  document.documentElement.dataset.theme = data.darkMode ? 'dark' : 'light';
  document.documentElement.dataset.accent = data.accent;
  const rows = [
    ...(path.length ? [backRow(data.title)] : []),
    ...(data.items.length ? data.items.map(row) : [el('p', { class: 'menu-empty', text: '(leer)' })]),
  ];
  list.replaceChildren(...rows);
  list.scrollTop = 0;
  invoke('popup_resize', { rows: rows.length }).catch(() => { /* Fenster wurde bereits geschlossen */ });
  list.querySelector('button')?.focus();
}

function moveFocus(step) {
  const buttons = [...list.querySelectorAll('button')];
  const index = buttons.indexOf(document.activeElement);
  buttons[(index + step + buttons.length) % buttons.length]?.focus();
}

document.addEventListener('contextmenu', (event) => event.preventDefault());
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') {
    invoke('popup_hide').catch(() => { /* bereits geschlossen */ });
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    moveFocus(event.key === 'ArrowDown' ? 1 : -1);
  } else if (event.key === 'ArrowLeft' && path.length) {
    showFolder(path.slice(0, -1));
  }
});

listen('popup-refresh', () => showFolder([]));
showFolder([]);
