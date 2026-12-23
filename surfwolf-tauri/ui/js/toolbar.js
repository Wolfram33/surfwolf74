// Werkzeugleiste: Navigation, Adressfeld mit Sicherheitsanzeige, Stern, Schutzschild, Menue.

import { FAILED, PAGE_DRAG_TYPE, call, findBookmarkByUrl, icon, runAction, showMenuBelow, store, subscribe } from './core.js';
import { confirmDialog, infoDialog } from './dialogs.js';
import { activeTab, selectTab, tabCommand, tabTitle } from './tabs.js';

const addressInput = document.getElementById('address');
const siteChip = document.getElementById('site-info');
const star = document.getElementById('bookmark-star');
const shield = document.getElementById('shield');
const reload = document.getElementById('nav-reload');
const DRAG_HINT = ' Ziehen: Seite als Favorit auf der Favoritenleiste oder in einem Ordner ablegen.';
const SPOOF_ADVICE = 'Solche Adressen sehen bekannten Seiten zum Verwechseln ähnlich, gehören aber jemand anderem.\n\nWas tun: Hier keine Passwörter, Codes oder Zahlungsdaten eingeben. Die gewünschte Seite lieber über einen Favoriten öffnen oder die Adresse selbst eintippen.';

function setButtonIcon(buttonElement, name, title) {
  if (buttonElement.dataset.icon !== name || !buttonElement.firstChild) {
    buttonElement.dataset.icon = name;
    buttonElement.replaceChildren(icon(name));
  }
  buttonElement.title = title;
  buttonElement.setAttribute('aria-label', title);
}

function renderSiteChip(info) {
  const isWeb = info && /^(https?|view-source):/.test(info.url);
  siteChip.hidden = !isWeb;
  if (!isWeb) { return; }
  const state = info.warning ? 'warning' : (info.secure ? 'secure' : 'insecure');
  const label = { warning: 'Gefälschte Adresse?', secure: '', insecure: 'Nicht sicher' }[state];
  const title = {
    warning: 'Warnung: Die Adresse dieser Seite könnte gefälscht sein. Klicken für Details.',
    secure: 'Die Verbindung ist verschlüsselt (https). Klicken für Details.',
    insecure: 'Die Verbindung ist nicht verschlüsselt (http). Klicken für Details.',
  }[state];
  siteChip.className = `site-chip site-chip--${state}`;
  siteChip.title = title + DRAG_HINT;
  siteChip.setAttribute('aria-label', title);
  siteChip.replaceChildren(icon(state === 'secure' ? 'lock' : 'warning'), label);
}

/** Das Schloss-Symbol laesst sich anfassen: Die Seite wird so zum Favoriten gezogen. */
function startPageDrag(event) {
  const tab = activeTab();
  if (!tab?.info || !/^https?:/.test(tab.info.url)) {
    event.preventDefault();
    return;
  }
  event.dataTransfer.setData(PAGE_DRAG_TYPE, JSON.stringify({ title: tabTitle(tab), url: tab.info.url }));
  // Fuer andere Programme (z. B. Desktop oder Editor) ist es eine gewoehnliche Adresse.
  event.dataTransfer.setData('text/uri-list', tab.info.url);
  event.dataTransfer.setData('text/plain', tab.info.url);
  event.dataTransfer.effectAllowed = 'copyLink';
}

function showSiteInfo() {
  const info = activeTab()?.info;
  if (!info) { return; }
  if (info.warning) {
    infoDialog({
      title: 'Adresse könnte gefälscht sein',
      message: `${info.warning.reason}\n\nEchter Server (Punycode): ${info.warning.realHost}\n\n${SPOOF_ADVICE}`,
    });
    return;
  }
  const connection = info.secure
    ? 'Die Verbindung zu dieser Website ist verschlüsselt (https). Niemand unterwegs kann mitlesen oder Inhalte verändern.'
    : 'Die Verbindung zu dieser Website ist nicht verschlüsselt (http). Eingaben können unterwegs mitgelesen werden – hier keine Passwörter oder Zahlungsdaten eingeben.';
  infoDialog({ title: info.host, message: connection });
}

function renderToolbar({ forceAddress = false } = {}) {
  const tab = activeTab();
  document.getElementById('nav-back').disabled = !tab?.canBack;
  document.getElementById('nav-forward').disabled = !tab?.canForward;
  document.getElementById('progress').hidden = !tab?.loading;
  setButtonIcon(reload, tab?.loading ? 'close' : 'reload', tab?.loading ? 'Laden abbrechen (Esc)' : 'Neu laden (F5)');
  renderSiteChip(tab?.info ?? null);
  // Die Adresse nicht ueberschreiben, waehrend der Nutzer gerade tippt.
  if (forceAddress || document.activeElement !== addressInput) {
    addressInput.value = tab?.info?.display ?? '';
  }
  const bookmarked = Boolean(tab?.info && findBookmarkByUrl(tab.info.url));
  star.classList.toggle('star--on', bookmarked);
  const starTitle = bookmarked ? 'Favorit bearbeiten (Strg+D)' : 'Seite zu Favoriten hinzufügen (Strg+D)';
  star.title = starTitle;
  star.setAttribute('aria-label', starTitle);
  star.setAttribute('aria-pressed', String(bookmarked));
}

function renderShield() {
  const strict = store.settings.strictMode;
  shield.classList.toggle('shield--strict', strict);
  const title = strict
    ? 'Strikter Schutz ist aktiv: privates Surfen, Tracker blockiert. Klicken zum Ausschalten.'
    : 'Normaler Schutz. Klicken für strikten Schutz (privates Surfen, Tracker blockiert).';
  shield.title = title;
  shield.setAttribute('aria-label', title);
  shield.setAttribute('aria-pressed', String(strict));
}

/** Laedt die Eingabe im aktiven Tab; bei verdaechtiger Adresse erst nach Rueckfrage. */
export async function navigate(input) {
  const label = store.activeLabel;
  if (!label) { return; }
  let outcome = await call('tab_navigate', { label, input, confirmed: false });
  if (outcome !== FAILED && !outcome.navigated) {
    const { reason, realHost } = outcome.warning;
    const proceed = await confirmDialog({
      title: 'Adresse könnte gefälscht sein',
      message: `${reason}\n\nEchter Server (Punycode): ${realHost}\n\nDie Adresse sieht womöglich wie eine bekannte Seite aus, führt aber woanders hin. Stammt sie aus einer E-Mail oder Nachricht, besser nicht öffnen und die Seite selbst eintippen.`,
      confirmLabel: 'Trotzdem öffnen',
      danger: true,
    });
    if (!proceed) { return; }
    outcome = await call('tab_navigate', { label, input, confirmed: true });
  }
  if (outcome !== FAILED) { addressInput.blur(); }
}

export async function focusAddress() {
  await call('ui_focus');
  addressInput.focus();
  addressInput.select();
}

function leaveAddress() {
  addressInput.blur();
  renderToolbar({ forceAddress: true });
  if (store.activeLabel) { selectTab(store.activeLabel); }
}

/** Schutzmodus wechseln: nur nach Rueckfrage, weil dabei alle Tabs neu geladen werden. */
export async function toggleStrict() {
  const enable = !store.settings.strictMode;
  const message = enable
    ? 'Strikter Schutz: Cookies, Cache und Anmeldungen gelten nur bis zum Ausschalten, bekannte Werbe- und Tracking-Dienste werden blockiert, Merkmale zur Wiedererkennung des Geräts werden vereinheitlicht.\n\nAlle Tabs werden neu geladen; Sie sind dort zunächst nirgends angemeldet. Manche Seiten funktionieren im strikten Schutz nur eingeschränkt.'
    : 'Zurück zum normalen Schutz: Alle Tabs werden neu geladen, die privaten Daten des strikten Schutzes werden verworfen.';
  const confirmed = await confirmDialog({
    title: enable ? 'Strikten Schutz einschalten?' : 'Strikten Schutz ausschalten?',
    message,
    confirmLabel: enable ? 'Einschalten' : 'Ausschalten',
  });
  if (confirmed) { runAction('update-settings', { strictMode: enable }); }
}

export function initToolbar() {
  for (const buttonElement of document.querySelectorAll('button[data-icon]')) {
    buttonElement.replaceChildren(icon(buttonElement.dataset.icon));
  }
  document.getElementById('nav-back').addEventListener('click', () => tabCommand('back'));
  document.getElementById('nav-forward').addEventListener('click', () => tabCommand('forward'));
  document.getElementById('nav-home').addEventListener('click', () => tabCommand('home'));
  reload.addEventListener('click', () => tabCommand(activeTab()?.loading ? 'stop' : 'reload'));
  document.getElementById('main-menu').addEventListener('click', (event) => showMenuBelow('main', null, event.currentTarget));
  siteChip.addEventListener('click', showSiteInfo);
  siteChip.draggable = true;
  siteChip.addEventListener('dragstart', startPageDrag);
  star.addEventListener('click', () => runAction('bookmark-page'));
  shield.addEventListener('click', toggleStrict);

  document.getElementById('address-form').addEventListener('submit', (event) => {
    event.preventDefault();
    navigate(addressInput.value);
  });
  addressInput.addEventListener('focus', () => addressInput.select());
  addressInput.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') { leaveAddress(); }
  });

  let lastActive = null;
  subscribe('tabs', () => {
    const switched = lastActive !== store.activeLabel;
    lastActive = store.activeLabel;
    renderToolbar({ forceAddress: switched });
  });
  subscribe('bookmarks', () => renderToolbar());
  subscribe('settings', renderShield);
}
