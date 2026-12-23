// Rahmen fuer ganzflaechige Ansichten (Favoriten, Einstellungen, Tastaturkuerzel).

import { el, iconButton, overlay } from './core.js';

const panel = document.getElementById('panel');
/** name -> { title, mount(options) -> Element } */
const registry = new Map();
let current = null;

export function registerPanel(name, definition) {
  registry.set(name, definition);
}

export function currentPanel() {
  return current;
}

/** Oeffnet eine Ansicht; `origin` ist der Knopf, aus dem sie sichtbar herauswaechst. */
export async function openPanel(name, options = {}) {
  const definition = registry.get(name);
  if (!definition) { return; }
  if (!current) { await overlay.acquire(); }
  current = name;
  const rect = options.origin?.getBoundingClientRect();
  panel.style.setProperty('--origin-x', rect ? `${rect.left + rect.width / 2}px` : '50%');
  const close = iconButton('close', 'Schließen (Esc)', closePanel);
  panel.replaceChildren(
    el('div', { class: 'panel-head' }, el('h1', { text: definition.title }), close),
    definition.mount(options),
  );
  // Aus- und wieder einblenden startet die Einblend-Animation neu.
  panel.hidden = true;
  requestAnimationFrame(() => {
    panel.hidden = false;
    (panel.querySelector('[data-autofocus]') ?? close).focus();
  });
}

export async function closePanel() {
  if (!current) { return; }
  current = null;
  panel.hidden = true;
  panel.replaceChildren();
  await overlay.release();
}
