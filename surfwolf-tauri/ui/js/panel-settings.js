// Einstellungen (Darstellung, Start, Schutz, Sperrliste, Daten) und die Hilfe zu Tastenkuerzeln.

import { FAILED, button, call, el, iconButton, publish, runAction, say, store, subscribe } from './core.js';
import { confirmDialog, retentionText } from './dialogs.js';
import { exportBookmarks, importBookmarks } from './panel-bookmarks.js';
import { currentPanel, registerPanel } from './panels.js';
import { PAGE_SHORTCUTS, SHORTCUTS } from './shortcuts.js';
import { toggleStrict } from './toolbar.js';
import { activeTab } from './tabs.js';

const ACCENT_NAMES = {
  bernstein: ['Bernstein', 36, '88%'], ozean: ['Ozean', 205, '88%'], wald: ['Wald', 140, '62%'], beere: ['Beere', 330, '78%'],
  koralle: ['Koralle', 12, '88%'], flieder: ['Flieder', 265, '80%'], mint: ['Mint', 168, '70%'], graphit: ['Graphit', 215, '14%'],
};
/** Bedienelemente, die bei geaenderten Einstellungen nachgefuehrt werden. */
const controls = { switches: new Map(), swatches: new Map(), zoom: null, home: null, blocked: null };

function card(title, ...children) {
  return el('section', { class: 'card glass' }, el('h2', { text: title }), ...children);
}

/** Schalter; `onToggle` ersetzt das direkte Speichern (z. B. fuer eine Rueckfrage). */
function switchRow(key, title, description, onToggle = null) {
  const input = el('input', {
    attrs: { type: 'checkbox', role: 'switch' },
    on: {
      change: () => {
        if (onToggle) {
          // Der Schalter folgt erst dem gespeicherten Zustand, nicht dem Klick.
          input.checked = store.settings[key];
          onToggle();
        } else {
          runAction('update-settings', { [key]: input.checked });
        }
      },
    },
  });
  controls.switches.set(key, input);
  return el('label', { class: 'switch' },
    el('span', { class: 'switch-text' }, el('strong', { text: title }), el('span', { class: 'hint', text: description })),
    input, el('span', { class: 'switch-track', attrs: { 'aria-hidden': 'true' } }));
}

function swatch(name) {
  const [label, hue, saturation] = ACCENT_NAMES[name] ?? [name, 0, '0%'];
  const node = el('button', {
    class: 'swatch',
    title: `Farbwelt ${label}`,
    attrs: { type: 'button', 'aria-label': `Farbwelt ${label}` },
    on: { click: () => runAction('update-settings', { accent: name }) },
  });
  node.style.setProperty('--swatch-h', String(hue));
  node.style.setProperty('--swatch-s', saturation);
  controls.swatches.set(name, node);
  return node;
}

function appearanceCard() {
  controls.zoom = el('strong', { attrs: { 'aria-live': 'polite' } });
  return card('Darstellung',
    switchRow('darkMode', 'Dunkles Design', 'Dunkle Oberfläche, angenehm bei wenig Licht.'),
    el('div', { class: 'field' }, el('span', { text: 'Farbwelt' }), el('div', { class: 'swatches' }, ...store.accents.map(swatch))),
    switchRow('invertColors', 'Webseiten-Farben invertieren', 'Macht helle Webseiten dunkel. Bilder und Videos behalten ihre Farben.'),
    switchRow('showBookmarksBar', 'Favoritenleiste anzeigen', 'Zeigt die Favoriten unter der Adressleiste.'),
    el('div', { class: 'row' }, el('span', { class: 'grow', text: 'Zoom der Webseiten' }),
      button('−', () => runAction('zoom-out'), 'button--small'), controls.zoom,
      button('+', () => runAction('zoom-in'), 'button--small'),
      button('Zurücksetzen', () => runAction('zoom-reset'), 'button--small')));
}

function startCard() {
  controls.home = el('input', { class: 'input', attrs: { type: 'text', inputmode: 'url', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Adresse der Startseite' } });
  const save = () => runAction('update-settings', { homeUrl: controls.home.value });
  const form = el('form', { class: 'row', on: { submit: (event) => { event.preventDefault(); save(); } } },
    el('div', { class: 'grow' }, controls.home),
    button('Speichern', save, 'button--primary'));
  return card('Startseite',
    el('p', { class: 'hint', text: 'Diese Seite öffnet sich beim Start, in neuen Tabs und über den Haus-Knopf.' }),
    form,
    el('div', { class: 'row' }, button('Aktuelle Seite verwenden', () => {
      const url = activeTab()?.info?.url;
      if (url) { runAction('update-settings', { homeUrl: url }); }
    }, 'button--small')));
}

function protectionCard() {
  return card('Schutz',
    switchRow('strictMode', 'Strikter Schutz', 'Privates Surfen ohne bleibende Cookies, blockierte Werbe- und Tracking-Dienste, vereinheitlichte Gerätemerkmale. Manche Seiten laufen damit eingeschränkt.', toggleStrict),
    switchRow('jsEnabled', 'JavaScript', 'Ausgeschaltet laden Seiten schneller und sicherer, viele funktionieren dann aber nicht. Alle Tabs werden neu geladen.'),
    el('p', { class: 'hint', text: 'Immer aktiv: Warnung vor gefälschten Adressen, Sperrliste, „Nicht verfolgen“ (DNT) und Global Privacy Control bei jedem Seitenaufruf.' }));
}

async function changeBlocklist(command, domain) {
  const list = await call(command, { domain });
  if (list === FAILED) { return false; }
  store.blocked = list;
  publish('blocked');
  return true;
}

async function unblock(domain) {
  const confirmed = await confirmDialog({ title: 'Website entsperren?', message: `„${domain}“ kann danach wieder aufgerufen werden.`, confirmLabel: 'Entsperren' });
  if (confirmed && await changeBlocklist('blocklist_remove', domain)) { say(`Website entsperrt: ${domain}`); }
}

function renderBlocked() {
  if (!controls.blocked) { return; }
  const rows = store.blocked.map((domain) => el('li', {},
    el('code', { class: 'grow', text: domain }),
    iconButton('trash', `Entsperren: ${domain}`, () => unblock(domain))));
  const empty = el('li', {}, el('span', { class: 'hint', text: 'Noch keine Website gesperrt. Gesperrte Websites erscheinen hier und lassen sich wieder freigeben.' }));
  controls.blocked.replaceChildren(...(rows.length ? rows : [empty]));
}

function blocklistCard() {
  const input = el('input', { class: 'input', attrs: { type: 'text', inputmode: 'url', spellcheck: 'false', autocomplete: 'off', placeholder: 'z. B. beispiel.de', 'aria-label': 'Domain, die gesperrt werden soll' } });
  const add = async () => {
    if (await changeBlocklist('blocklist_add', input.value)) {
      say(`Website gesperrt: ${input.value.trim()}`);
      input.value = '';
    }
  };
  controls.blocked = el('ul', { class: 'plain-list' });
  const section = card('Gesperrte Websites',
    el('p', { class: 'hint', text: 'Gesperrte Websites und ihre Unterseiten werden nie geladen – auch nicht als Teil anderer Seiten.' }),
    el('form', { class: 'row', on: { submit: (event) => { event.preventDefault(); add(); } } },
      el('div', { class: 'grow' }, input), button('Sperren', add, 'button--primary')),
    controls.blocked);
  section.id = 'card-blocklist';
  return section;
}

function dataCard() {
  const section = card('Daten und Info',
    el('div', { class: 'row' }, button('Favoriten exportieren', exportBookmarks, '', 'download'), button('Favoriten importieren', importBookmarks, '', 'upload')),
    el('p', { class: 'hint', text: retentionText() }),
    el('p', { class: 'hint', text: `SurfWolf74 Version ${store.version}. Konzeption und Programmierung: Rob de Roy. Die Seiten zeigt die WebView2-Technik von Windows an; Sicherheitsupdates dafür kommen automatisch über Windows.` }));
  section.id = 'card-about';
  return section;
}

function syncControls() {
  if (currentPanel() !== 'settings') { return; }
  for (const [key, input] of controls.switches) { input.checked = Boolean(store.settings[key]); }
  for (const [name, node] of controls.swatches) { node.setAttribute('aria-pressed', String(name === store.settings.accent)); }
  controls.zoom.textContent = `${Math.round(store.settings.zoom * 100)} %`;
  if (document.activeElement !== controls.home) { controls.home.value = store.settings.homeUrl; }
}

function mountSettings({ section } = {}) {
  controls.switches.clear();
  controls.swatches.clear();
  const body = el('div', { class: 'panel-body' }, appearanceCard(), startCard(), protectionCard(), blocklistCard(), dataCard());
  queueMicrotask(() => {
    syncControls();
    renderBlocked();
    if (section) { body.querySelector(`#card-${section}`)?.scrollIntoView({ block: 'start' }); }
  });
  return body;
}

function shortcutList(rows) {
  return el('dl', { class: 'shortcuts' }, ...rows.flatMap(([keys, text]) => [el('dt', {}, el('kbd', { text: keys })), el('dd', { text })]));
}

function displayKeys(keys) {
  const names = { ctrl: 'Strg', shift: 'Umschalt', alt: 'Alt', tab: 'Tab', home: 'Pos1', '+': 'Plus', '-': 'Minus' };
  return keys.split(/\+(?=.)/).map((key) => names[key] ?? key.toUpperCase()).join('+');
}

function mountShortcuts() {
  const browser = SHORTCUTS.filter(([, , , text]) => text).map(([keys, , , text]) => [displayKeys(keys), text]);
  return el('div', { class: 'panel-body' },
    card('Browser', shortcutList(browser)),
    card('In der Webseite', shortcutList(PAGE_SHORTCUTS)));
}

export function initSettingsPanels() {
  registerPanel('settings', { title: 'Einstellungen', mount: mountSettings });
  registerPanel('shortcuts', { title: 'Tastaturkürzel', mount: mountShortcuts });
  subscribe('settings', syncControls);
  subscribe('blocked', renderBlocked);
}
