// Statusleiste: Linkziel unter dem Mauszeiger, kurze Meldungen und aktive Einstellungen.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const MESSAGE_VISIBLE_MS = 4000;
const textBox = document.getElementById('status-text');
const badgeList = document.getElementById('status-badges');
/** Dauerhafter Text (Linkziel); kurze Meldungen ueberdecken ihn nur voruebergehend. */
let hoverText = { text: '', warn: false };
let messageTimer = null;

function show({ text, warn }) {
  textBox.textContent = warn && text ? `Vorsicht, mögliche gefälschte Adresse: ${text}` : text;
  textBox.title = text;
  textBox.classList.toggle('status-text--warn', Boolean(warn && text));
}

function handleText({ text, warn, transient }) {
  clearTimeout(messageTimer);
  if (!transient) {
    hoverText = { text, warn };
    show(hoverText);
    return;
  }
  textBox.textContent = text;
  textBox.title = text;
  textBox.classList.toggle('status-text--warn', Boolean(warn));
  messageTimer = setTimeout(() => show(hoverText), MESSAGE_VISIBLE_MS);
}

function badge(text, kind) {
  const item = document.createElement('li');
  item.textContent = text;
  if (kind) { item.className = `badge--${kind}`; }
  return item;
}

function handleInfo(info) {
  document.documentElement.dataset.theme = info.darkMode ? 'dark' : 'light';
  document.documentElement.dataset.accent = info.accent;
  const zoom = Math.round(info.zoom * 100);
  badgeList.replaceChildren(...[
    info.strictMode ? badge('Strikter Schutz', 'accent') : null,
    info.jsEnabled ? null : badge('JavaScript aus', 'danger'),
    info.invertColors ? badge('Farben invertiert', '') : null,
    zoom === 100 ? null : badge(`Zoom ${zoom} %`, ''),
  ].filter(Boolean));
}

async function start() {
  document.addEventListener('contextmenu', (event) => event.preventDefault());
  try {
    await listen('status-text', (event) => handleText(event.payload));
    await listen('status-info', (event) => handleInfo(event.payload));
    handleInfo(await invoke('status_init'));
  } catch {
    textBox.textContent = 'Die Statusleiste konnte nicht verbunden werden.';
  }
}

start();
