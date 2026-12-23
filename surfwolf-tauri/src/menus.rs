//! Native Aufklappmenues: Hauptmenue und Kontextmenues (Favoriten-Ordner klappen in popup.rs auf).
//!
//! Die Oberflaeche ist nur ein schmaler Streifen ueber der Webseite; Menues
//! muessen aber ueber die Seite ragen. Deshalb zeichnet sie das System.
//! Jede Auswahl geht als Aktion "name" oder "name:argument" an die Oberflaeche.

use tauri::menu::{CheckMenuItem, ContextMenu, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::{AppHandle, LogicalPosition, Manager, Webview, Wry};

use crate::address::effective_host;
use crate::bookmarks::{find, Node};
use crate::layout;
use crate::state::{ensure_ui, send_action, state, AppState};
use crate::util::{lock, user_error};

type Item = Box<dyn IsMenuItem<Wry>>;
type Items = tauri::Result<Vec<Item>>;

const MAX_LABEL_CHARS: usize = 60;
const MENU_FAILED: &str = "Das Menü konnte nicht geöffnet werden.";

/// "&" ist in Windows-Menues das Zeichen fuer Tastenkuerzel und muss verdoppelt werden.
fn label(text: &str) -> String {
    let shortened: String = text.chars().take(MAX_LABEL_CHARS).collect();
    let suffix = if text.chars().count() > MAX_LABEL_CHARS { "…" } else { "" };
    format!("{shortened}{suffix}").replace('&', "&&")
}

fn text(app: &AppHandle, id: &str, title: &str) -> tauri::Result<Item> {
    Ok(Box::new(MenuItem::with_id(app, id, title, true, None::<&str>)?))
}

fn check(app: &AppHandle, id: &str, title: &str, checked: bool) -> tauri::Result<Item> {
    Ok(Box::new(CheckMenuItem::with_id(app, id, title, true, checked, None::<&str>)?))
}

fn separator(app: &AppHandle) -> tauri::Result<Item> {
    Ok(Box::new(PredefinedMenuItem::separator(app)?))
}

fn refs(items: &[Item]) -> Vec<&dyn IsMenuItem<Wry>> {
    items.iter().map(|item| item.as_ref()).collect()
}

fn active_host(app: &AppHandle) -> Option<String> {
    let webview = state(app).active_tab().and_then(|label| app.get_webview(&label))?;
    let url = webview.url().ok()?;
    matches!(url.scheme(), "http" | "https" | "view-source").then(|| effective_host(&url)).flatten()
}

fn main_menu(app: &AppHandle, app_state: &AppState) -> Items {
    let settings = app_state.settings();
    let zoom = (settings.zoom * 100.0).round();
    let mut items = vec![
        text(app, "new-tab", "Neuer Tab\tStrg+T")?,
        text(app, "reopen-tab", "Geschlossenen Tab wiederherstellen\tStrg+Umschalt+T")?,
        separator(app)?,
        text(app, "bookmark-page", "Seite zu Favoriten hinzufügen\tStrg+D")?,
        text(app, "bookmarks-manager", "Favoriten verwalten\tStrg+Umschalt+O")?,
        check(app, "toggle-bookmarks-bar", "Favoritenleiste anzeigen\tStrg+Umschalt+B", settings.show_bookmarks_bar)?,
        separator(app)?,
        text(app, "zoom-in", &format!("Vergrößern (aktuell {zoom} %)\tStrg+Plus"))?,
        text(app, "zoom-out", "Verkleinern\tStrg+Minus")?,
        text(app, "zoom-reset", "Zoom zurücksetzen\tStrg+0")?,
        text(app, "fullscreen", "Vollbild\tF11")?,
        text(app, "print", "Drucken …\tStrg+P")?,
        separator(app)?,
        check(app, "toggle-js", "JavaScript", settings.js_enabled)?,
        check(app, "toggle-strict", "Strikter Schutz (privat, Tracker blockiert)", settings.strict_mode)?,
        check(app, "toggle-dark", "Dunkles Design", settings.dark_mode)?,
        check(app, "toggle-invert", "Webseiten-Farben invertieren", settings.invert_colors)?,
        separator(app)?,
    ];
    if let Some(host) = active_host(app) {
        let blocked = app_state.is_blocked(&host);
        let (action, verb) = if blocked { ("unblock-site", "entsperren") } else { ("block-site", "sperren") };
        items.push(text(app, &format!("{action}:{host}"), &label(&format!("{host} {verb}")))?);
    }
    items.extend([
        text(app, "blocklist", "Gesperrte Websites verwalten")?,
        separator(app)?,
        text(app, "external", "Im Standardbrowser öffnen\tStrg+E")?,
        text(app, "view-source", "Quelltext anzeigen\tStrg+U")?,
        text(app, "devtools", "Entwicklerwerkzeuge\tF12")?,
        separator(app)?,
        text(app, "settings", "Einstellungen")?,
        text(app, "shortcuts", "Tastaturkürzel")?,
        text(app, "about", "Über SurfWolf74")?,
    ]);
    Ok(items)
}

fn bookmark_menu(app: &AppHandle, node: &Node) -> Items {
    let id = node.id();
    let mut items = match node {
        Node::Bookmark { .. } => vec![
            text(app, &format!("bm-open:{id}"), "Öffnen")?,
            text(app, &format!("bm-open-tab:{id}"), "In neuem Tab öffnen")?,
        ],
        Node::Folder { .. } => vec![
            text(app, &format!("bm-open-all:{id}"), "Alle in Tabs öffnen")?,
            text(app, &format!("bookmark-page:{id}"), "Aktuelle Seite hier hinzufügen")?,
            text(app, &format!("folder-add:{id}"), "Neuer Unterordner …")?,
            text(app, &format!("bm-unpack:{id}"), "Ordner auflösen (Inhalt eine Ebene höher) …")?,
        ],
    };
    let rename = if matches!(node, Node::Folder { .. }) { "Umbenennen …" } else { "Bearbeiten …" };
    items.extend([
        separator(app)?,
        text(app, &format!("bm-edit:{id}"), rename)?,
        text(app, &format!("bm-delete:{id}"), "Löschen …")?,
    ]);
    Ok(items)
}

fn bar_menu(app: &AppHandle) -> Items {
    Ok(vec![
        text(app, "bookmark-page", "Aktuelle Seite hinzufügen …")?,
        text(app, "folder-add", "Neuer Ordner …")?,
        separator(app)?,
        text(app, "bookmarks-manager", "Favoriten verwalten")?,
        text(app, "toggle-bookmarks-bar", "Favoritenleiste ausblenden")?,
    ])
}

fn tab_menu(app: &AppHandle, tab: &str) -> Items {
    Ok(vec![
        text(app, &format!("tab-reload:{tab}"), "Neu laden")?,
        text(app, &format!("tab-duplicate:{tab}"), "Tab duplizieren")?,
        separator(app)?,
        text(app, &format!("tab-close:{tab}"), "Tab schließen")?,
        text(app, &format!("tab-close-others:{tab}"), "Andere Tabs schließen")?,
        text(app, "reopen-tab", "Geschlossenen Tab wiederherstellen")?,
    ])
}

fn build_items(app: &AppHandle, kind: &str, id: Option<&str>) -> Result<Vec<Item>, String> {
    let app_state = state(app);
    let failed = |error: tauri::Error| user_error(MENU_FAILED, error);
    let missing = || "Dieser Favorit existiert nicht mehr.".to_string();
    // Die Favoriten werden kopiert, damit die Sperre waehrend der Menue-Anzeige frei ist.
    let bookmarks = lock(&app_state.bookmarks).items.clone();
    match (kind, id) {
        ("main", _) => main_menu(app, app_state).map_err(failed),
        ("bar", _) => bar_menu(app).map_err(failed),
        ("tab", Some(tab)) => tab_menu(app, tab).map_err(failed),
        ("bookmark", Some(id)) => bookmark_menu(app, find(&bookmarks, id).ok_or_else(missing)?).map_err(failed),
        _ => Err(user_error(MENU_FAILED, kind)),
    }
}

/// Zeigt ein Menue an der Position (x, y) in logischen Pixeln relativ zum Fenster.
#[tauri::command]
pub async fn menu_show(caller: Webview, app: AppHandle, kind: String, id: Option<String>, x: f64, y: f64) -> Result<(), String> {
    ensure_ui(&caller)?;
    let items = build_items(&app, &kind, id.as_deref())?;
    let window = layout::main_window(&app).ok_or_else(|| user_error(MENU_FAILED, "Fenster fehlt"))?;
    let menu = Menu::with_items(&app, &refs(&items)).map_err(|error| user_error(MENU_FAILED, error))?;
    menu.popup_at(window, LogicalPosition::new(x, y))
        .map_err(|error| user_error(MENU_FAILED, error))
}

pub fn handle_menu_event(app: &AppHandle, event: MenuEvent) {
    let id = event.id().0.as_str();
    match id.split_once(':') {
        Some((action, arg)) => send_action(app, action, Some(arg.to_string())),
        None => send_action(app, id, None),
    }
}
