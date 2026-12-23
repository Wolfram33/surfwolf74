//! Aufklappliste fuer Favoriten-Ordner als eigenes kleines Fenster.
//!
//! Anders als ein Systemmenue besteht sie aus HTML. Dadurch lassen sich ihre
//! Eintraege anfassen und auf die Favoritenleiste oder in andere Ordner ziehen.
//! Das Fenster wird einmal angelegt und danach nur noch ein- und ausgeblendet.

use serde::Serialize;
use tauri::{AppHandle, LogicalSize, Manager, PhysicalPosition, Webview, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

use crate::bookmarks::{find, Node};
use crate::layout;
use crate::logging;
use crate::state::{emit, ensure_ui, send_action, state};
use crate::util::{lock, user_error};

pub const POPUP_LABEL: &str = "menu";
const EVENT_POPUP_REFRESH: &str = "popup-refresh";
/// Masse in logischen Pixeln; ROW_HEIGHT und PADDING muessen zu ui/css/menu.css passen.
const WIDTH: f64 = 360.0;
const ROW_HEIGHT: f64 = 34.0;
const PADDING: f64 = 14.0;
const MAX_VISIBLE_ROWS: usize = 16;
const POPUP_FAILED: &str = "Der Ordner konnte nicht geöffnet werden.";
/// Aktionen, die die Liste ausloesen darf.
const ALLOWED_ACTIONS: [&str; 2] = ["bm-open", "bm-open-tab"];

/// Was die Liste zuletzt zeigen sollte: einen Ordner oder den Rest der Leiste ab einer Position.
#[derive(Clone)]
pub struct PopupRequest {
    kind: String,
    id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PopupItem {
    id: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PopupData {
    title: String,
    items: Vec<PopupItem>,
    dark_mode: bool,
    accent: String,
}

fn ensure_popup(caller: &Webview) -> Result<(), String> {
    if caller.label() == POPUP_LABEL {
        Ok(())
    } else {
        Err("Dieser Aufruf ist nicht erlaubt.".to_string())
    }
}

fn height_for(rows: usize) -> f64 {
    rows.clamp(1, MAX_VISIBLE_ROWS) as f64 * ROW_HEIGHT + PADDING
}

/// Titel und Eintraege fuer einen Ordner (`folder_id`) oder fuer die gemerkte Anfrage.
fn content(app: &AppHandle, folder_id: Option<&str>) -> Result<(String, Vec<Node>), String> {
    let app_state = state(app);
    let request = lock(&app_state.popup).clone();
    let bookmarks = lock(&app_state.bookmarks);
    let missing = || "Dieser Ordner existiert nicht mehr.".to_string();
    let folder = |id: &str| match find(&bookmarks.items, id) {
        Some(Node::Folder { title, children, .. }) => Ok((title.clone(), children.clone())),
        _ => Err(missing()),
    };
    match (folder_id, request) {
        (Some(id), _) => folder(id),
        (None, Some(PopupRequest { kind, id: Some(id) })) if kind == "folder" => folder(&id),
        // Favoriten, die in der Leiste keinen Platz mehr haben (ab Position `id`).
        (None, Some(PopupRequest { kind, id: Some(start) })) if kind == "overflow" => {
            let start = start.parse::<usize>().unwrap_or(0).min(bookmarks.items.len());
            Ok(("Weitere Favoriten".to_string(), bookmarks.items[start..].to_vec()))
        }
        _ => Err(missing()),
    }
}

fn build_window(app: &AppHandle) -> Result<WebviewWindow, String> {
    WebviewWindowBuilder::new(app, POPUP_LABEL, WebviewUrl::App("menu.html".into()))
        .title("Favoriten")
        .decorations(false)
        .resizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .visible(false)
        .focused(false)
        .disable_drag_drop_handler()
        .inner_size(WIDTH, height_for(1))
        // Die Liste zeigt nur die eigene Seite und verlaesst sie nie.
        .on_navigation(|url| url.host_str() == Some("tauri.localhost"))
        .build()
        .map_err(|error| user_error(POPUP_FAILED, error))
}

fn hide_popup(app: &AppHandle) {
    if let Some(Err(error)) = app.get_webview_window(POPUP_LABEL).map(|popup| popup.hide()) {
        logging::failure("Aufklappliste nicht ausblendbar", error);
    }
}

/// Blendet die Liste aus, sobald sie den Fokus verliert (Klick daneben).
pub fn hide_on_blur(app: &AppHandle, focused: bool) {
    if !focused {
        hide_popup(app);
    }
}

/// Zeigt die Liste unter dem angeklickten Knopf; (x, y) in logischen Pixeln relativ zum Hauptfenster.
#[tauri::command]
pub async fn popup_show(caller: Webview, app: AppHandle, kind: String, id: Option<String>, x: f64, y: f64) -> Result<(), String> {
    ensure_ui(&caller)?;
    let failed = |error: tauri::Error| user_error(POPUP_FAILED, error);
    *lock(&state(&app).popup) = Some(PopupRequest { kind, id });
    let (_, items) = content(&app, None)?;
    let main = layout::main_window(&app).ok_or_else(|| user_error(POPUP_FAILED, "Fenster fehlt"))?;
    let scale = main.scale_factor().map_err(failed)?;
    let origin = main.inner_position().map_err(failed)?;
    let main_width = f64::from(main.inner_size().map_err(failed)?.width);
    // Die Liste bleibt innerhalb des Browserfensters, auch bei Ordnern ganz rechts.
    let left = (x * scale).min(main_width - WIDTH * scale).max(0.0);
    let popup = match app.get_webview_window(POPUP_LABEL) {
        Some(popup) => popup,
        None => build_window(&app)?,
    };
    popup.set_size(LogicalSize::new(WIDTH, height_for(items.len()))).map_err(failed)?;
    popup
        .set_position(PhysicalPosition::new(origin.x + left as i32, origin.y + (y * scale) as i32))
        .map_err(failed)?;
    popup.show().and_then(|_| popup.set_focus()).map_err(failed)?;
    emit(&app, POPUP_LABEL, EVENT_POPUP_REFRESH, ());
    Ok(())
}

/// Inhalt fuer die Liste; ohne `id` der zuletzt angeforderte Ordner, mit `id` ein Unterordner.
#[tauri::command]
pub async fn popup_data(caller: Webview, app: AppHandle, id: Option<String>) -> Result<PopupData, String> {
    ensure_popup(&caller)?;
    let (title, nodes) = content(&app, id.as_deref())?;
    let settings = state(&app).settings();
    let items = nodes
        .into_iter()
        .map(|node| match node {
            Node::Bookmark { id, title, url } => PopupItem { id, title, url: Some(url) },
            Node::Folder { id, title, .. } => PopupItem { id, title, url: None },
        })
        .collect();
    Ok(PopupData { title, items, dark_mode: settings.dark_mode, accent: settings.accent })
}

/// Passt die Hoehe an, wenn die Liste in einen Unterordner wechselt.
#[tauri::command]
pub async fn popup_resize(caller: Webview, app: AppHandle, rows: usize) -> Result<(), String> {
    ensure_popup(&caller)?;
    if let Some(popup) = app.get_webview_window(POPUP_LABEL) {
        popup
            .set_size(LogicalSize::new(WIDTH, height_for(rows)))
            .map_err(|error| user_error(POPUP_FAILED, error))?;
    }
    Ok(())
}

#[tauri::command]
pub async fn popup_hide(caller: Webview, app: AppHandle) -> Result<(), String> {
    ensure_popup(&caller)?;
    hide_popup(&app);
    Ok(())
}

/// Ein Eintrag wurde angeklickt: Liste schliessen und die Oberflaeche den Favoriten oeffnen lassen.
#[tauri::command]
pub async fn popup_action(caller: Webview, app: AppHandle, action: String, arg: String) -> Result<(), String> {
    ensure_popup(&caller)?;
    if !ALLOWED_ACTIONS.contains(&action.as_str()) {
        return Err(user_error("Unbekannte Aktion.", action));
    }
    hide_popup(&app);
    send_action(&app, &action, Some(arg));
    Ok(())
}
