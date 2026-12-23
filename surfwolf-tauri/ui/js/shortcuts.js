// Tastenkuerzel der Oberflaeche. Die Tabelle fuer Tasten, die in einer Webseite
// gedrueckt werden, steht in src/platform.rs (dort gibt es keine DOM-Ereignisse).

import { runAction, say } from './core.js';

/** [Tasten, Aktion, Argument, Beschreibung fuer die Hilfe]; ohne Beschreibung erscheint der Eintrag dort nicht. */
export const SHORTCUTS = [
  ['ctrl+t', 'new-tab', null, 'Neuer Tab'],
  ['ctrl+w', 'close-tab', null, 'Tab schließen'],
  ['ctrl+f4', 'close-tab', null, null],
  ['ctrl+shift+t', 'reopen-tab', null, 'Geschlossenen Tab wiederherstellen'],
  ['ctrl+tab', 'next-tab', null, 'Nächster Tab'],
  ['ctrl+shift+tab', 'prev-tab', null, 'Vorheriger Tab'],
  ['ctrl+1', 'tab-number', '1', 'Tab 1 bis 8 wählen (Strg+9: letzter Tab)'],
  ['ctrl+l', 'focus-address', null, 'Adressleiste'],
  ['alt+d', 'focus-address', null, null],
  ['f6', 'focus-address', null, null],
  ['f5', 'reload', null, 'Neu laden'],
  ['ctrl+r', 'reload', null, null],
  ['alt+home', 'home', null, 'Startseite'],
  ['ctrl+d', 'bookmark-page', null, 'Seite zu Favoriten hinzufügen'],
  ['ctrl+shift+o', 'bookmarks-manager', null, 'Favoriten verwalten'],
  ['ctrl+shift+b', 'toggle-bookmarks-bar', null, 'Favoritenleiste ein-/ausblenden'],
  ['ctrl++', 'zoom-in', null, 'Vergrößern'],
  ['ctrl+=', 'zoom-in', null, null],
  ['ctrl+-', 'zoom-out', null, 'Verkleinern'],
  ['ctrl+0', 'zoom-reset', null, 'Zoom zurücksetzen'],
  ['f11', 'fullscreen', null, 'Vollbild'],
  ['ctrl+p', 'print', null, 'Drucken'],
  ['ctrl+e', 'external', null, 'Im Standardbrowser öffnen'],
  ['ctrl+u', 'view-source', null, 'Quelltext anzeigen'],
  ['f12', 'devtools', null, 'Entwicklerwerkzeuge'],
];

/** Kuerzel, die nur gelten, wenn die Webseite den Fokus hat (erledigt die Seite selbst). */
export const PAGE_SHORTCUTS = [
  ['Strg+F', 'Auf der Seite suchen'],
  ['Alt+Pfeil links / rechts', 'Zurück / Vorwärts'],
  ['Esc', 'Laden abbrechen, Vollbild verlassen'],
  ['Tab / Umschalt+Tab', 'Nächstes / vorheriges Element'],
  ['Leertaste / Umschalt+Leertaste', 'Seite nach unten / oben blättern'],
];

function keyName(event) {
  const parts = [event.ctrlKey ? 'ctrl' : '', event.shiftKey ? 'shift' : '', event.altKey ? 'alt' : '', event.key.toLowerCase()];
  return parts.filter(Boolean).join('+');
}

export function handleShortcut(event) {
  const name = keyName(event);
  if (name === 'ctrl+f') {
    // Sonst wuerde die Suche nur die schmale Oberflaeche durchsuchen statt der Webseite.
    event.preventDefault();
    say('Zum Suchen zuerst in die Webseite klicken, dann Strg+F drücken.');
    return true;
  }
  const digit = /^ctrl\+([1-9])$/.exec(name);
  const found = digit ? [name, 'tab-number', digit[1]] : SHORTCUTS.find(([keys]) => keys === name);
  if (!found) { return false; }
  event.preventDefault();
  runAction(found[1], found[2]);
  return true;
}
