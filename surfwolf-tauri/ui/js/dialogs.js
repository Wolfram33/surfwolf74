// Eigene Dialoge (Bestaetigung, Hinweis, Favorit bearbeiten) statt alert()/confirm().

import { changeBookmarks, childrenOf, el, findParentId, flatten, overlay, store } from './core.js';

const dialog = document.getElementById('dialog');
const ROOT_VALUE = '';
/** Dialoge erscheinen nacheinander, nie uebereinander. */
let queue = Promise.resolve();

function actionButton({ label, value, kind = '' }) {
  return el('button', { class: `button ${kind}`.trim(), attrs: { type: 'submit', value } }, el('span', { text: label }));
}

/**
 * Zeigt einen Dialog und liefert den Wert des gewaehlten Knopfs ('' beim Abbrechen mit Esc).
 * `onSubmit(value, form)` darf `false` liefern, um den Dialog offen zu halten.
 */
function showDialog({ title, body, actions, onSubmit }) {
  const run = async () => {
    await overlay.acquire();
    const form = el('form', { attrs: { method: 'dialog' } },
      el('h2', { text: title }),
      ...body,
      el('div', { class: 'row row--end' }, ...actions.map(actionButton)));
    dialog.replaceChildren(form);
    dialog.returnValue = '';
    return new Promise((resolve) => {
      form.addEventListener('submit', async (event) => {
        const value = event.submitter?.value ?? '';
        if (!onSubmit) { return; }
        event.preventDefault();
        event.submitter.disabled = true;
        const keepOpen = (await onSubmit(value, form)) === false;
        event.submitter.disabled = false;
        if (!keepOpen) { dialog.close(value); }
      });
      dialog.addEventListener('close', async () => {
        await overlay.release();
        resolve(dialog.returnValue);
      }, { once: true });
      dialog.showModal();
    });
  };
  queue = queue.then(run, run);
  return queue;
}

export async function confirmDialog({ title, message, confirmLabel, danger = false }) {
  const value = await showDialog({
    title,
    body: [el('p', { text: message })],
    actions: [
      { label: 'Abbrechen', value: '' },
      { label: confirmLabel, value: 'ok', kind: danger ? 'button--danger' : 'button--primary' },
    ],
  });
  return value === 'ok';
}

export function infoDialog({ title, message }) {
  return showDialog({
    title,
    body: [el('p', { text: message })],
    actions: [{ label: 'Schließen', value: 'ok', kind: 'button--primary' }],
  });
}

function field(label, input, hint = null) {
  return el('label', { class: 'field' }, el('span', { text: label }), input, hint ? el('p', { class: 'hint', text: hint }) : null);
}

function textInput(name, value, attrs = {}) {
  const input = el('input', { class: 'input', attrs: { name, type: 'text', autocomplete: 'off', spellcheck: 'false', required: '', ...attrs } });
  input.value = value ?? '';
  return input;
}

/** Auswahl des Zielordners; `excludeId` blendet einen Ordner samt Inhalt aus. */
function folderSelect(selectedId, excludeId = null) {
  const select = el('select', { class: 'input select', attrs: { name: 'parent' } },
    el('option', { text: 'Favoritenleiste (oberste Ebene)', attrs: { value: ROOT_VALUE } }));
  const excludedPrefix = [];
  for (const { node, path } of flatten()) {
    if (node.type !== 'folder') { continue; }
    while (excludedPrefix.length && path.length <= excludedPrefix[0]) { excludedPrefix.pop(); }
    if (node.id === excludeId) { excludedPrefix.push(path.length); }
    if (excludedPrefix.length) { continue; }
    select.append(el('option', { text: `${'   '.repeat(path.length + 1)}${node.title}`, attrs: { value: node.id } }));
  }
  select.value = selectedId ?? ROOT_VALUE;
  return select;
}

/** Speichert Aenderungen an einem vorhandenen Eintrag; verschiebt ihn bei Bedarf in einen anderen Ordner. */
async function saveExisting(node, data) {
  const newParent = data.get('parent') || null;
  const args = { id: node.id, title: data.get('title'), url: node.type === 'bookmark' ? data.get('url') : null };
  if (!await changeBookmarks('bookmark_update', args)) { return false; }
  if (newParent !== findParentId(node.id)) {
    return changeBookmarks('bookmark_move', { id: node.id, parentId: newParent, index: childrenOf(newParent).length });
  }
  return true;
}

/**
 * Favorit anlegen oder bearbeiten.
 * `node`: vorhandener Eintrag (Bearbeiten) oder null (Neu, dann gelten title/url/parentId als Vorgabe).
 */
export function bookmarkDialog({ node = null, title = '', url = '', parentId = null, warning = null }) {
  const isFolder = node?.type === 'folder';
  const body = [
    warning ? el('p', { class: 'error-text', text: `Vorsicht: ${warning}` }) : null,
    field('Name', textInput('title', node?.title ?? title, { maxlength: '200' })),
    isFolder ? null : field('Adresse', textInput('url', node?.url ?? url, { inputmode: 'url', maxlength: '4000' })),
    field('Ordner', folderSelect(node ? findParentId(node.id) : parentId, isFolder ? node.id : null)),
  ].filter(Boolean);
  return showDialog({
    title: node ? (isFolder ? 'Ordner bearbeiten' : 'Favorit bearbeiten') : 'Favorit hinzufügen',
    body,
    actions: [{ label: 'Abbrechen', value: '' }, { label: 'Speichern', value: 'save', kind: 'button--primary' }],
    onSubmit: (value, form) => {
      if (value !== 'save') { return true; }
      const data = new FormData(form);
      if (node) { return saveExisting(node, data); }
      return changeBookmarks('bookmark_add', {
        parentId: data.get('parent') || null, title: data.get('title'), url: data.get('url'), index: null,
      });
    },
  });
}

export function folderDialog({ parentId = null }) {
  return showDialog({
    title: 'Neuer Ordner',
    body: [
      field('Name', textInput('title', '', { maxlength: '200', placeholder: 'z. B. Nachrichten' })),
      field('Liegt in', folderSelect(parentId)),
    ],
    actions: [{ label: 'Abbrechen', value: '' }, { label: 'Anlegen', value: 'save', kind: 'button--primary' }],
    onSubmit: (value, form) => {
      if (value !== 'save') { return true; }
      const data = new FormData(form);
      return changeBookmarks('bookmark_add_folder', { parentId: data.get('parent') || null, title: data.get('title') });
    },
  });
}

function countInside(node) {
  return node.type === 'folder' ? node.children.reduce((sum, child) => sum + 1 + countInside(child), 0) : 0;
}

/** Loeschen nur nach Rueckfrage. */
export async function deleteBookmarkDialog(node) {
  const inside = countInside(node);
  const message = node.type === 'folder'
    ? `Der Ordner „${node.title}“ wird gelöscht${inside ? ` – mitsamt ${inside} enthaltenen Einträgen` : ''}. Das lässt sich nicht rückgängig machen.`
    : `Der Favorit „${node.title}“ wird gelöscht.`;
  const confirmed = await confirmDialog({ title: 'Wirklich löschen?', message, confirmLabel: 'Löschen', danger: true });
  return confirmed ? changeBookmarks('bookmark_delete', { id: node.id }) : false;
}

export function isDialogOpen() {
  return dialog.open;
}

export function retentionText() {
  const { logDays, backupDays, backupKeep } = store.retention;
  return `Protokolle werden nach ${logDays} Tagen gelöscht. Von den Favoriten entsteht an jedem Tag mit Änderungen eine Sicherung; sie wird nach ${backupDays} Tagen gelöscht, die ${backupKeep} neuesten bleiben immer erhalten.`;
}
