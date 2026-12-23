// Tab-Leiste: anlegen, wechseln, schliessen, umsortieren.

import { FAILED, avatar, call, el, hostOf, icon, publish, showMenu, store, subscribe } from './core.js';

const NEW_TAB_TITLE = 'Neuer Tab';
const MAX_CLOSED_TABS = 10;
const TAB_DRAG_TYPE = 'application/x-surfwolf-tab';

const tabList = document.getElementById('tab-list');
const indicator = el('div', { class: 'tab-indicator', attrs: { 'aria-hidden': 'true' } });
/** label -> Element; so bleiben Tabs beim Aktualisieren erhalten und flackern nicht. */
const elements = new Map();
/** Adressen geschlossener Tabs fuer "Geschlossenen Tab wiederherstellen". */
const closedUrls = [];
/** Geschlossene Tabs koennen noch Nachzuegler-Meldungen schicken; die werden verworfen. */
const closedLabels = new Set();

export function activeTab() {
  return store.tabs.get(store.activeLabel) ?? null;
}

export function tabTitle(tab) {
  return tab.title || tab.info?.display || NEW_TAB_TITLE;
}

function emptyTab(url = '') {
  return { title: '', info: url ? { url, display: url, host: hostOf(url), secure: url.startsWith('https:') } : null, loading: true, canBack: false, canForward: false };
}

function createTabElement(label) {
  const select = el('button', {
    class: 'tab-select',
    attrs: { type: 'button' },
    on: { click: () => selectTab(label) },
  }, el('span', { class: 'tab-title' }));
  const close = el('button', {
    class: 'tab-close',
    attrs: { type: 'button' },
    on: { click: () => closeTab(label) },
  }, icon('close'));
  const element = el('div', {
    class: 'tab',
    data: { label },
    attrs: { draggable: 'true' },
    on: {
      auxclick: (event) => { if (event.button === 1) { closeTab(label); } },
      contextmenu: (event) => { event.preventDefault(); showMenu('tab', label, event.clientX, event.clientY); },
      dragstart: (event) => {
        event.dataTransfer.setData(TAB_DRAG_TYPE, label);
        event.dataTransfer.effectAllowed = 'move';
        element.classList.add('tab--dragging');
      },
      dragend: () => element.classList.remove('tab--dragging'),
      dragover: (event) => markDropSide(event, element),
      dragleave: () => clearDropSide(element),
      drop: (event) => dropTab(event, element, label),
    },
  }, select, close);
  elements.set(label, element);
  return element;
}

function updateTabElement(element, label, tab) {
  const title = tabTitle(tab);
  const isActive = label === store.activeLabel;
  element.classList.toggle('tab--active', isActive);
  element.classList.toggle('tab--loading', Boolean(tab.loading));
  const select = element.firstElementChild;
  select.title = title;
  select.setAttribute('aria-pressed', String(isActive));
  const host = tab.info?.host ?? '';
  if (select.dataset.host !== host) {
    select.dataset.host = host;
    select.querySelector('.avatar')?.remove();
    select.prepend(avatar(host));
  }
  select.querySelector('.tab-title').textContent = title;
  const close = element.lastElementChild;
  close.title = 'Tab schließen (Strg+W)';
  close.setAttribute('aria-label', `Tab schließen: ${title}`);
}

function positionIndicator() {
  const active = elements.get(store.activeLabel);
  if (!active) {
    indicator.style.width = '0px';
    return;
  }
  indicator.style.width = `${active.offsetWidth}px`;
  indicator.style.transform = `translateX(${active.offsetLeft}px)`;
}

function renderTabs() {
  for (const [label, element] of elements) {
    if (!store.tabs.has(label)) {
      element.remove();
      elements.delete(label);
    }
  }
  let previous = indicator;
  for (const [label, tab] of store.tabs) {
    const element = elements.get(label) ?? createTabElement(label);
    updateTabElement(element, label, tab);
    if (previous.nextElementSibling !== element) { previous.after(element); }
    previous = element;
  }
  requestAnimationFrame(positionIndicator);
}

// ---------- Umsortieren per Drag & Drop ----------

function dropsAfter(event, element) {
  const rect = element.getBoundingClientRect();
  return event.clientX > rect.left + rect.width / 2;
}

function clearDropSide(element) {
  element.classList.remove('tab--drop-before', 'tab--drop-after');
}

function markDropSide(event, element) {
  if (!event.dataTransfer.types.includes(TAB_DRAG_TYPE)) { return; }
  event.preventDefault();
  const after = dropsAfter(event, element);
  element.classList.toggle('tab--drop-after', after);
  element.classList.toggle('tab--drop-before', !after);
}

function dropTab(event, element, targetLabel) {
  const movedLabel = event.dataTransfer.getData(TAB_DRAG_TYPE);
  clearDropSide(element);
  if (!movedLabel || movedLabel === targetLabel || !store.tabs.has(movedLabel)) { return; }
  event.preventDefault();
  const moved = store.tabs.get(movedLabel);
  const entries = [...store.tabs].filter(([label]) => label !== movedLabel);
  const index = entries.findIndex(([label]) => label === targetLabel) + (dropsAfter(event, element) ? 1 : 0);
  entries.splice(index, 0, [movedLabel, moved]);
  store.tabs = new Map(entries);
  publish('tabs');
}

// ---------- Aktionen ----------

export async function openTab(input, { background = false } = {}) {
  const label = await call('tab_open', { input: input ?? null, background });
  if (label === FAILED) { return null; }
  // Statusmeldungen koennen vor der Antwort eintreffen und den Tab schon angelegt haben.
  if (!store.tabs.has(label)) { store.tabs.set(label, emptyTab(input?.includes('://') ? input : '')); }
  if (!background) { store.activeLabel = label; }
  publish('tabs');
  return label;
}

export async function selectTab(label) {
  if (!store.tabs.has(label)) { return; }
  if (await call('tab_select', { label }) === FAILED) { return; }
  store.activeLabel = label;
  publish('tabs');
}

export async function closeTab(label = store.activeLabel) {
  const tab = store.tabs.get(label);
  if (!tab) { return; }
  const labels = [...store.tabs.keys()];
  const index = labels.indexOf(label);
  const neighbour = labels[index + 1] ?? labels[index - 1] ?? null;
  if (tab.info?.url) {
    closedUrls.push(tab.info.url);
    closedUrls.splice(0, closedUrls.length - MAX_CLOSED_TABS);
  }
  closedLabels.add(label);
  await call('tab_close', { label });
  store.tabs.delete(label);
  if (label !== store.activeLabel) {
    publish('tabs');
  } else if (neighbour) {
    store.activeLabel = null;
    await selectTab(neighbour);
  } else {
    // Der letzte Tab wurde geschlossen: Der Browser bleibt offen und zeigt die Startseite.
    store.activeLabel = null;
    await openTab();
  }
}

export async function closeOtherTabs(keepLabel) {
  for (const label of [...store.tabs.keys()].filter((other) => other !== keepLabel)) {
    await closeTab(label);
  }
}

export function reopenTab() {
  const url = closedUrls.pop();
  return url ? openTab(url) : null;
}

export function duplicateTab(label) {
  const url = store.tabs.get(label)?.info?.url;
  return url ? openTab(url) : null;
}

/** Wechselt zum naechsten (+1) oder vorigen (-1) Tab, am Ende wieder von vorn. */
export function cycleTab(step) {
  const labels = [...store.tabs.keys()];
  const index = labels.indexOf(store.activeLabel);
  if (labels.length > 1) { selectTab(labels[(index + step + labels.length) % labels.length]); }
}

/** Strg+1 bis Strg+8 waehlen den Tab an dieser Stelle, Strg+9 den letzten. */
export function selectTabNumber(number) {
  const labels = [...store.tabs.keys()];
  const label = number >= 9 ? labels.at(-1) : labels[number - 1];
  if (label) { selectTab(label); }
}

export function tabCommand(action, label = store.activeLabel) {
  return label ? call('tab_command', { label, action }) : null;
}

/** Nach einem Wechsel des Schutzmodus haben alle Tabs neue Kennungen. */
export function relabelTabs(pairs) {
  if (!pairs.length) { return; }
  const renamed = new Map(pairs);
  store.tabs = new Map([...store.tabs]
    .filter(([label]) => renamed.has(label))
    .map(([label, tab]) => [renamed.get(label), { ...tab, loading: true }]));
  for (const label of renamed.keys()) { closedLabels.add(label); }
  store.activeLabel = renamed.get(store.activeLabel) ?? store.tabs.keys().next().value ?? null;
  publish('tabs');
}

export function applyTabUpdate({ label, info, title, loading, canBack, canForward }) {
  if (closedLabels.has(label)) { return; }
  const tab = store.tabs.get(label) ?? emptyTab();
  const pageChanged = info && tab.info && info.url !== tab.info.url && title === undefined && info.host !== tab.info.host;
  Object.assign(tab, {
    info: info ?? tab.info,
    // Wechselt die Website, gilt der alte Titel nicht mehr, bis die neue Seite ihren meldet.
    title: title ?? (pageChanged ? '' : tab.title),
    loading: loading ?? tab.loading,
    canBack: canBack ?? tab.canBack,
    canForward: canForward ?? tab.canForward,
  });
  store.tabs.set(label, tab);
  publish('tabs');
}

export function initTabs() {
  tabList.append(indicator);
  document.getElementById('tab-new').addEventListener('click', () => openTab());
  window.addEventListener('resize', positionIndicator);
  subscribe('tabs', renderTabs);
}
