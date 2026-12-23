// Favoritenleiste: Eintraege der obersten Ebene als Knoepfe, Ordner als Aufklappmenue.

import { BOOKMARK_DRAG_TYPE, PAGE_DRAG_TYPE, avatar, button, changeBookmarks, childrenOf, el, findNode, findParentId, hostOf, icon, iconButton, runAction, say, showFolderList, showMenu, store, subscribe } from './core.js';

const OVERFLOW_BUTTON_WIDTH = 38;
const DROP_CLASSES = ['bookmark-chip--drop-before', 'bookmark-chip--drop-after', 'bookmark-chip--drop-into'];

const bar = document.getElementById('bookmarks-bar');
let overflowButton = null;

/** Wo ein gezogener Eintrag landet: vor, hinter oder (bei Ordnern, in der Mitte) im Ziel. */
function dropZone(event, chip, node) {
  const rect = chip.getBoundingClientRect();
  const ratio = (event.clientX - rect.left) / rect.width;
  if (node.type === 'folder' && ratio > 0.25 && ratio < 0.75) { return 'into'; }
  return ratio < 0.5 ? 'before' : 'after';
}

function acceptsDrag(event) {
  const types = event.dataTransfer.types;
  return types.includes(BOOKMARK_DRAG_TYPE) || types.includes(PAGE_DRAG_TYPE);
}

function draggedPage(event) {
  try {
    return JSON.parse(event.dataTransfer.getData(PAGE_DRAG_TYPE) || 'null');
  } catch {
    return null;
  }
}

async function addPage(page, parentId, index) {
  if (await changeBookmarks('bookmark_add', { parentId, title: page.title, url: page.url, index })) {
    say(`Favorit hinzugefügt: ${page.title}`);
  }
}

/** Ablegen auf einem Eintrag der Leiste: vorhandenen Favoriten verschieben oder die gezogene Seite neu anlegen. */
function dropOnChip(event, node, zone) {
  const page = draggedPage(event);
  if (!page) { return moveRelative(event.dataTransfer.getData(BOOKMARK_DRAG_TYPE), node, zone); }
  if (zone === 'into') { return addPage(page, node.id, null); }
  const parentId = findParentId(node.id);
  const index = childrenOf(parentId).findIndex((sibling) => sibling.id === node.id) + (zone === 'after' ? 1 : 0);
  return addPage(page, parentId, index);
}

/** Verschiebt einen Eintrag relativ zu einem Ziel in derselben Liste (gemeinsam mit der Verwaltung genutzt). */
export function moveRelative(movedId, target, zone) {
  if (!movedId || movedId === target.id) { return false; }
  if (zone === 'into') {
    return changeBookmarks('bookmark_move', { id: movedId, parentId: target.id, index: target.children.length });
  }
  const parentId = findParentId(target.id);
  const siblings = (parentId === null ? store.bookmarks : findNode(parentId).children).filter((node) => node.id !== movedId);
  const index = siblings.findIndex((node) => node.id === target.id) + (zone === 'after' ? 1 : 0);
  return changeBookmarks('bookmark_move', { id: movedId, parentId, index });
}

function createChip(node) {
  const isFolder = node.type === 'folder';
  const chip = el('button', {
    class: 'bookmark-chip',
    title: isFolder ? `Ordner: ${node.title}` : `${node.title}\n${node.url}`,
    attrs: { type: 'button', draggable: 'true', ...(isFolder ? { 'aria-haspopup': 'menu' } : {}) },
    on: {
      click: (event) => (isFolder
        ? showFolderList('folder', node.id, chip)
        : runAction(event.ctrlKey ? 'bm-open-tab' : 'bm-open', node.id)),
      auxclick: (event) => { if (event.button === 1 && !isFolder) { runAction('bm-open-tab', node.id); } },
      contextmenu: (event) => { event.preventDefault(); event.stopPropagation(); showMenu('bookmark', node.id, event.clientX, event.clientY); },
      dragstart: (event) => {
        event.dataTransfer.setData(BOOKMARK_DRAG_TYPE, node.id);
        event.dataTransfer.effectAllowed = 'move';
        chip.classList.add('bookmark-chip--dragging');
      },
      dragend: () => chip.classList.remove('bookmark-chip--dragging'),
      dragover: (event) => {
        if (!acceptsDrag(event)) { return; }
        event.preventDefault();
        event.stopPropagation();
        chip.classList.remove(...DROP_CLASSES);
        chip.classList.add(`bookmark-chip--drop-${dropZone(event, chip, node)}`);
      },
      dragleave: () => chip.classList.remove(...DROP_CLASSES),
      drop: (event) => {
        event.preventDefault();
        event.stopPropagation();
        chip.classList.remove(...DROP_CLASSES);
        dropOnChip(event, node, dropZone(event, chip, node));
      },
    },
  }, isFolder ? icon('folder') : avatar(hostOf(node.url)), el('span', { text: node.title }));
  return chip;
}

/** Blendet Eintraege aus, die nicht mehr in die Leiste passen, und zeigt dafuer den Mehr-Knopf. */
function fitToWidth() {
  const chips = [...bar.querySelectorAll('.bookmark-chip')];
  chips.forEach((chip) => chip.classList.remove('bookmark-chip--hidden'));
  const limit = bar.clientWidth - OVERFLOW_BUTTON_WIDTH;
  let firstHidden = chips.findIndex((chip) => chip.offsetLeft + chip.offsetWidth > limit);
  const allFit = chips.length === 0 || chips.at(-1).offsetLeft + chips.at(-1).offsetWidth <= bar.clientWidth - 4;
  if (allFit) { firstHidden = -1; }
  chips.forEach((chip, index) => chip.classList.toggle('bookmark-chip--hidden', firstHidden >= 0 && index >= firstHidden));
  if (overflowButton) {
    overflowButton.hidden = firstHidden < 0;
    overflowButton.dataset.start = String(firstHidden);
  }
}

function renderEmpty() {
  bar.replaceChildren(el('div', { class: 'bookmarks-empty' },
    el('span', { text: 'Hier erscheinen Ihre Favoriten.' }),
    button('Aktuelle Seite hinzufügen', () => runAction('bookmark-page'), 'button--small')));
}

function renderBar() {
  bar.hidden = !store.settings.showBookmarksBar;
  if (bar.hidden) { return; }
  if (store.bookmarks.length === 0) {
    renderEmpty();
    return;
  }
  overflowButton = iconButton('more', 'Weitere Favoriten', () => showFolderList('overflow', overflowButton.dataset.start, overflowButton), 'bookmarks-overflow');
  overflowButton.setAttribute('aria-haspopup', 'menu');
  bar.replaceChildren(...store.bookmarks.map(createChip), overflowButton);
  fitToWidth();
}

export function initBookmarksBar() {
  bar.addEventListener('contextmenu', (event) => {
    event.preventDefault();
    showMenu('bar', null, event.clientX, event.clientY);
  });
  // Ablegen auf der freien Flaeche haengt den Eintrag ans Ende der Leiste.
  bar.addEventListener('dragover', (event) => {
    if (acceptsDrag(event)) {
      event.preventDefault();
      bar.classList.add('bookmarks-bar--drop');
    }
  });
  bar.addEventListener('dragleave', () => bar.classList.remove('bookmarks-bar--drop'));
  bar.addEventListener('drop', (event) => {
    event.preventDefault();
    bar.classList.remove('bookmarks-bar--drop');
    const page = draggedPage(event);
    const id = event.dataTransfer.getData(BOOKMARK_DRAG_TYPE);
    if (page) {
      addPage(page, null, null);
    } else if (id) {
      changeBookmarks('bookmark_move', { id, parentId: null, index: store.bookmarks.length });
    }
  });
  new ResizeObserver(() => { if (!bar.hidden && store.bookmarks.length) { fitToWidth(); } }).observe(bar);
  subscribe('bookmarks', renderBar);
  subscribe('settings', renderBar);
}
