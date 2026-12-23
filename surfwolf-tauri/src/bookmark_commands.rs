//! Befehle der Favoritenverwaltung fuer die Oberflaeche. Jeder liefert den neuen Baum.

use std::fs;

use serde::Serialize;
use serde_json::json;
use tauri::{AppHandle, Manager, Webview};

use crate::bookmarks::{BookmarkStore, Node};
use crate::bookmarks_io::{export_html, parse_import};
use crate::logging;
use crate::state::{ensure_ui, state};
use crate::util::{local_now, lock, user_error};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    items: Vec<Node>,
    imported: usize,
}

/// Fuehrt eine Aenderung am Favoritenbaum aus und liefert den neuen Stand.
fn change(caller: &Webview, app: &AppHandle, action: impl FnOnce(&mut BookmarkStore) -> Result<(), String>) -> Result<Vec<Node>, String> {
    ensure_ui(caller)?;
    let app_state = state(app);
    let mut store = lock(&app_state.bookmarks);
    action(&mut store)?;
    Ok(store.items.clone())
}

#[tauri::command]
pub async fn bookmark_add(caller: Webview, app: AppHandle, parent_id: Option<String>, title: String, url: String, index: Option<usize>) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.add_bookmark(parent_id.as_deref(), &title, &url, index))
}

#[tauri::command]
pub async fn bookmark_add_folder(caller: Webview, app: AppHandle, parent_id: Option<String>, title: String) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.add_folder(parent_id.as_deref(), &title))
}

#[tauri::command]
pub async fn bookmark_update(caller: Webview, app: AppHandle, id: String, title: String, url: Option<String>) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.update(&id, &title, url.as_deref()))
}

#[tauri::command]
pub async fn bookmark_delete(caller: Webview, app: AppHandle, id: String) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.delete(&id))
}

#[tauri::command]
pub async fn bookmark_move(caller: Webview, app: AppHandle, id: String, parent_id: Option<String>, index: usize) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.move_node(&id, parent_id.as_deref(), index))
}

#[tauri::command]
pub async fn bookmark_sort(caller: Webview, app: AppHandle, parent_id: Option<String>) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.sort(parent_id.as_deref()))
}

#[tauri::command]
pub async fn bookmark_unpack(caller: Webview, app: AppHandle, id: String) -> Result<Vec<Node>, String> {
    change(&caller, &app, |store| store.unpack(&id))
}

/// Liest eine Datei ein, die der Nutzer in der Oberflaeche ausgewaehlt hat.
#[tauri::command]
pub async fn bookmarks_import(caller: Webview, app: AppHandle, file_name: String, content: String) -> Result<ImportResult, String> {
    ensure_ui(&caller)?;
    let nodes = parse_import(&file_name, &content)?;
    let app_state = state(&app);
    let mut store = lock(&app_state.bookmarks);
    let imported = store.import(nodes)?;
    Ok(ImportResult { items: store.items.clone(), imported })
}

/// Schreibt die Favoriten als HTML-Datei in den Download-Ordner und liefert deren Pfad.
#[tauri::command]
pub async fn bookmarks_export(caller: Webview, app: AppHandle) -> Result<String, String> {
    ensure_ui(&caller)?;
    let failed = "Die Favoriten konnten nicht exportiert werden. Bitte Schreibrechte im Download-Ordner prüfen.";
    let html = export_html(&lock(&state(&app).bookmarks).items);
    let dir = app.path().download_dir().map_err(|error| user_error(failed, error))?;
    let path = dir.join(format!("favoriten_surfwolf74_{}.html", local_now().file_stamp()));
    fs::write(&path, html).map_err(|error| user_error(failed, error))?;
    logging::info("Favoriten exportiert", json!({}));
    Ok(path.display().to_string())
}
