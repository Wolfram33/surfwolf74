// Favoritenverwaltung: Ordnerbaum, Liste mit Suche, Sortieren, Verschieben, Import und Export.

import { BOOKMARK_DRAG_TYPE, FAILED, avatar, button, call, changeBookmarks, childrenOf, el, findNode, findParentId, flatten, hostOf, icon, iconButton, publish, runAction, say, showMenu, store, subscribe } from './core.js';
import { moveRelative } from './bookmarks-bar.js';
import { bookmarkDialog, deleteBookmarkDialog, folderDialog, infoDialog } from './dialogs.js';
import { currentPanel, registerPanel } from './panels.js';

const fileInput = document.getElementById('import-file');
const DROP_CLASSES = ['entry--drop-before', 'entry--drop-after', 'tree-item--drop'];
/** Angezeigter Ordner (null = Favoritenleiste) und Suchtext der Verwaltung. */
const view = { folderId: null, query: '', tree: null, entries: null, folderTools: null };

/** Rechtsklick auf einen Eintrag oder Ordner oeffnet dasselbe Menue wie in der Favoritenleiste. */
function nodeMenu(id) {
  return (event) => {
    event.preventDefault();
    event.stopPropagation();
    showMenu('bookmark', id, event.clientX, event.clientY);
  };
}

export async function exportBookmarks() {
  const path = await call('bookmarks_export');
  if (path !== FAILED) {
    infoDialog({ title: 'Favoriten exportiert', message: `Die Datei liegt im Download-Ordner:\n${path}\n\nSie lässt sich in Chrome, Edge und Firefox importieren und dient zugleich als Sicherung.` });
  }
}

export function importBookmarks() {
  fileInput.value = '';
  fileInput.click();
}

async function readImportFile() {
  const file = fileInput.files[0];
  if (!file) { return; }
  const result = await call('bookmarks_import', { fileName: file.name, content: await file.text() });
  if (result === FAILED) { return; }
  store.bookmarks = result.items;
  publish('bookmarks');
  say(`${result.imported} Favoriten importiert – sie liegen im neuen Ordner „Importiert“.`);
}

function selectFolder(folderId) {
  view.folderId = folderId;
  view.query = '';
  renderManager();
}

function dropOnFolder(event, folderId, item) {
  event.preventDefault();
  item.classList.remove(...DROP_CLASSES);
  const id = event.dataTransfer.getData(BOOKMARK_DRAG_TYPE);
  if (id && id !== folderId) {
    changeBookmarks('bookmark_move', { id, parentId: folderId, index: childrenOf(folderId).length });
  }
}

function treeItem(folderId, title) {
  const item = el('button', {
    class: 'tree-item',
    attrs: { type: 'button', 'aria-current': String(folderId === view.folderId && !view.query) },
    on: {
      click: () => selectFolder(folderId),
      ...(folderId === null ? {} : { contextmenu: nodeMenu(folderId) }),
      dragover: (event) => {
        if (event.dataTransfer.types.includes(BOOKMARK_DRAG_TYPE)) {
          event.preventDefault();
          item.classList.add('tree-item--drop');
        }
      },
      dragleave: () => item.classList.remove('tree-item--drop'),
      drop: (event) => dropOnFolder(event, folderId, item),
    },
  }, icon('folder'), el('span', { text: title }));
  return item;
}

function treeBranch(nodes) {
  const folders = nodes.filter((node) => node.type === 'folder');
  if (!folders.length) { return null; }
  return el('ul', {}, ...folders.map((folder) => el('li', {}, treeItem(folder.id, folder.title), treeBranch(folder.children))));
}

function verticalZone(event, row, node) {
  const rect = row.getBoundingClientRect();
  const ratio = (event.clientY - rect.top) / rect.height;
  if (node.type === 'folder' && ratio > 0.3 && ratio < 0.7) { return 'into'; }
  return ratio < 0.5 ? 'before' : 'after';
}

function moveByStep(node, step) {
  const parentId = findParentId(node.id);
  const index = childrenOf(parentId).findIndex((sibling) => sibling.id === node.id) + step;
  if (index >= 0 && index < childrenOf(parentId).length) {
    changeBookmarks('bookmark_move', { id: node.id, parentId, index });
  }
}

function openEntry(node) {
  if (node.type === 'folder') {
    selectFolder(node.id);
  } else {
    runAction('bm-open', node.id);
  }
}

function entryActions(node, searching) {
  const reorder = searching ? [] : [
    iconButton('up', 'Nach oben verschieben', () => moveByStep(node, -1)),
    iconButton('down', 'Nach unten verschieben', () => moveByStep(node, 1)),
  ];
  return el('div', { class: 'entry-actions' }, ...reorder,
    iconButton('edit', `Bearbeiten: ${node.title}`, () => bookmarkDialog({ node })),
    iconButton('trash', `Löschen: ${node.title}`, () => deleteBookmarkDialog(node)));
}

function entryRow({ node, path }, searching) {
  const isFolder = node.type === 'folder';
  const detail = isFolder ? (node.children.length === 1 ? '1 Eintrag' : `${node.children.length} Einträge`) : node.url;
  const where = searching && path.length ? el('small', { class: 'entry-path', text: path.join(' › ') }) : null;
  const row = el('li', {
    class: 'entry',
    attrs: searching ? {} : { draggable: 'true' },
    on: searching ? { contextmenu: nodeMenu(node.id) } : {
      contextmenu: nodeMenu(node.id),
      dragstart: (event) => {
        event.dataTransfer.setData(BOOKMARK_DRAG_TYPE, node.id);
        event.dataTransfer.effectAllowed = 'move';
        row.classList.add('entry--dragging');
      },
      dragend: () => row.classList.remove('entry--dragging'),
      dragover: (event) => {
        if (!event.dataTransfer.types.includes(BOOKMARK_DRAG_TYPE)) { return; }
        event.preventDefault();
        row.classList.remove(...DROP_CLASSES);
        const zone = verticalZone(event, row, node);
        row.classList.add(zone === 'into' ? 'tree-item--drop' : `entry--drop-${zone}`);
      },
      dragleave: () => row.classList.remove(...DROP_CLASSES),
      drop: (event) => {
        event.preventDefault();
        row.classList.remove(...DROP_CLASSES);
        moveRelative(event.dataTransfer.getData(BOOKMARK_DRAG_TYPE), node, verticalZone(event, row, node));
      },
    },
  },
  el('span', { class: 'entry-icon' }, isFolder ? icon('folder') : avatar(hostOf(node.url))),
  el('button', {
    class: 'entry-main',
    title: isFolder ? 'Ordner öffnen' : 'Im aktuellen Tab öffnen',
    attrs: { type: 'button' },
    on: { click: () => openEntry(node) },
  }, el('strong', { text: node.title }), el('small', { text: detail }), where),
  entryActions(node, searching));
  return row;
}

function emptyState(searching) {
  const message = searching
    ? `Kein Favorit passt zu „${view.query}“.`
    : 'Dieser Ordner ist noch leer. Hier erscheinen Favoriten, die Sie anlegen oder per Ziehen hierher verschieben.';
  return el('li', { class: 'empty' }, icon('star'), el('p', { text: message }),
    searching ? null : button('Favorit anlegen', () => bookmarkDialog({ parentId: view.folderId }), 'button--primary', 'plus'));
}

function visibleEntries() {
  const query = view.query.trim().toLowerCase();
  if (!query) {
    return childrenOf(view.folderId).map((node) => ({ node, path: [] }));
  }
  return flatten().filter(({ node }) => node.title.toLowerCase().includes(query)
    || (node.type === 'bookmark' && node.url.toLowerCase().includes(query)));
}

/** Zeile ueber der Liste: welcher Ordner offen ist, samt Umbenennen und Loeschen dieses Ordners. */
function renderFolderTools(searching) {
  const folder = view.folderId === null ? null : findNode(view.folderId);
  const heading = searching ? 'Suchergebnisse' : (folder ? `Ordner: ${folder.title}` : 'Favoritenleiste (oberste Ebene)');
  const tools = folder && !searching ? [
    button('Umbenennen', () => bookmarkDialog({ node: folder }), 'button--small', 'edit'),
    button('Auflösen', () => runAction('bm-unpack', folder.id), 'button--small', 'up'),
    button('Ordner löschen', () => deleteBookmarkDialog(folder), 'button--small button--danger', 'trash'),
  ] : [];
  view.folderTools.replaceChildren(el('strong', { class: 'grow', text: heading }), ...tools);
}

function renderManager() {
  if (currentPanel() !== 'bookmarks' || !view.tree) { return; }
  if (view.folderId !== null && findNode(view.folderId)?.type !== 'folder') { view.folderId = null; }
  const searching = Boolean(view.query.trim());
  renderFolderTools(searching);
  view.tree.replaceChildren(el('li', {}, treeItem(null, 'Favoritenleiste'), treeBranch(store.bookmarks)));
  const entries = visibleEntries();
  view.entries.replaceChildren(...(entries.length
    ? entries.map((entry) => entryRow(entry, searching))
    : [emptyState(searching)]));
}

function mountManager() {
  const search = el('input', {
    class: 'input',
    attrs: { type: 'search', placeholder: 'Favoriten durchsuchen (Name oder Adresse)', 'aria-label': 'Favoriten durchsuchen', 'data-autofocus': '' },
    on: { input: (event) => { view.query = event.target.value; renderManager(); } },
  });
  search.value = view.query;
  view.tree = el('ul', { class: 'tree glass', attrs: { 'aria-label': 'Ordner' } });
  view.entries = el('ul', { class: 'entries glass', attrs: { 'aria-label': 'Favoriten im gewählten Ordner' } });
  view.folderTools = el('div', { class: 'row' });
  const root = el('div', { class: 'manager' },
    el('div', { class: 'manager-tools' }, search,
      button('Favorit', () => bookmarkDialog({ parentId: view.folderId }), 'button--primary', 'plus'),
      button('Ordner', () => folderDialog({ parentId: view.folderId }), '', 'folder'),
      button('A–Z', () => changeBookmarks('bookmark_sort', { parentId: view.folderId }), '', 'sort'),
      button('Importieren', importBookmarks, '', 'upload'),
      button('Exportieren', exportBookmarks, '', 'download')),
    view.folderTools,
    el('div', { class: 'manager-columns' }, view.tree, view.entries));
  queueMicrotask(renderManager);
  return root;
}

export function initBookmarkManager() {
  fileInput.addEventListener('change', readImportFile);
  registerPanel('bookmarks', { title: 'Favoriten', mount: mountManager });
  subscribe('bookmarks', renderManager);
}
