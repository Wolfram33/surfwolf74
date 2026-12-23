//! Allgemeine Befehle der Oberflaeche: Start, Einstellungen, Sperrliste, Fensteraufteilung.

use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Manager, Url, Webview};

use crate::bookmarks::{Node, BACKUP_KEEP_NEWEST, BACKUP_RETENTION_DAYS};
use crate::logging::LOG_RETENTION_DAYS;
use crate::settings::{Settings, SettingsPatch, ACCENTS, ZOOM_MAX, ZOOM_MIN, ZOOM_STEP};
use crate::state::{emit, ensure_ui, state, EVENT_STATUS_INFO, EVENT_STATUS_TEXT, STATUS_WEBVIEW, UI_WEBVIEW};
use crate::util::lock;
use crate::{layout, logging, platform, tabs};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitData {
    version: &'static str,
    settings: Settings,
    bookmarks: Vec<Node>,
    blocked: Vec<String>,
    accents: [&'static str; 8],
    zoom: [f64; 3],
    start_urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notice: Option<String>,
    retention: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsResult {
    settings: Settings,
    /// Beim Wechsel des Schutzmodus werden Tabs neu angelegt: alte -> neue Kennung.
    relabel: Vec<(String, String)>,
}

fn blocked_list(app: &AppHandle) -> Vec<String> {
    state(app)
        .blocklist
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .list()
}

/// Adressen aus der Kommandozeile (z. B. wenn SurfWolf74 einen Link oeffnen soll).
fn start_urls() -> Vec<String> {
    std::env::args()
        .skip(1)
        .filter_map(|arg| Url::parse(&arg).ok())
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| url.to_string())
        .collect()
}

fn status_info(settings: &Settings) -> Value {
    json!({
        "darkMode": settings.dark_mode,
        "accent": settings.accent,
        "strictMode": settings.strict_mode,
        "jsEnabled": settings.js_enabled,
        "invertColors": settings.invert_colors,
        "zoom": settings.zoom,
    })
}

#[tauri::command]
pub async fn app_init(caller: Webview, app: AppHandle) -> Result<InitData, String> {
    ensure_ui(&caller)?;
    let app_state = state(&app);
    Ok(InitData {
        version: env!("CARGO_PKG_VERSION"),
        settings: app_state.settings(),
        bookmarks: lock(&app_state.bookmarks).items.clone(),
        blocked: blocked_list(&app),
        accents: ACCENTS,
        zoom: [ZOOM_MIN, ZOOM_MAX, ZOOM_STEP],
        start_urls: start_urls(),
        notice: lock(&app_state.start_notice).take(),
        retention: json!({
            "logDays": LOG_RETENTION_DAYS,
            "backupDays": BACKUP_RETENTION_DAYS,
            "backupKeep": BACKUP_KEEP_NEWEST,
        }),
    })
}

/// Die Statusleiste holt sich beim Laden ihren Anfangszustand.
#[tauri::command]
pub async fn status_init(caller: Webview, app: AppHandle) -> Result<Value, String> {
    if caller.label() != STATUS_WEBVIEW && caller.label() != UI_WEBVIEW {
        return Err("Dieser Aufruf ist nicht erlaubt.".to_string());
    }
    Ok(status_info(&state(&app).settings()))
}

#[tauri::command]
pub async fn status_show(caller: Webview, app: AppHandle, text: String, warn: bool) -> Result<(), String> {
    ensure_ui(&caller)?;
    emit(&app, STATUS_WEBVIEW, EVENT_STATUS_TEXT, json!({ "text": text, "warn": warn, "transient": true }));
    Ok(())
}

#[tauri::command]
pub async fn settings_update(caller: Webview, app: AppHandle, patch: SettingsPatch) -> Result<SettingsResult, String> {
    ensure_ui(&caller)?;
    let app_state = state(&app);
    let (before, after) = {
        let mut settings = lock(&app_state.settings);
        let before = settings.clone();
        settings.apply(patch)?;
        settings.save(&app_state.data_dir)?;
        (before, settings.clone())
    };
    // Ab hier ist die Sperre frei: Die folgenden Schritte warten auf den Hauptthread.
    let mut relabel = Vec::new();
    if before.strict_mode != after.strict_mode {
        logging::info("Schutzmodus geändert", json!({ "strikt": after.strict_mode }));
        relabel = tabs::rebuild_tabs(&app);
    } else {
        if before.js_enabled != after.js_enabled {
            tabs::apply_javascript(&app, after.js_enabled);
        }
        if before.invert_colors != after.invert_colors {
            tabs::apply_invert(&app, after.invert_colors);
        }
        if before.zoom != after.zoom {
            tabs::apply_zoom(&app, after.zoom);
        }
    }
    emit(&app, STATUS_WEBVIEW, EVENT_STATUS_INFO, status_info(&after));
    Ok(SettingsResult { settings: after, relabel })
}

#[tauri::command]
pub async fn blocklist_add(caller: Webview, app: AppHandle, domain: String) -> Result<Vec<String>, String> {
    ensure_ui(&caller)?;
    let added = state(&app)
        .blocklist
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .add(&domain)?;
    platform::sync_block_filter(&app, &added, true);
    tabs::leave_blocked_site(&app);
    Ok(blocked_list(&app))
}

#[tauri::command]
pub async fn blocklist_remove(caller: Webview, app: AppHandle, domain: String) -> Result<Vec<String>, String> {
    ensure_ui(&caller)?;
    state(&app)
        .blocklist
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&domain)?;
    platform::sync_block_filter(&app, &domain, false);
    Ok(blocked_list(&app))
}

#[tauri::command]
pub async fn ui_set_chrome_height(caller: Webview, app: AppHandle, height: f64) -> Result<(), String> {
    ensure_ui(&caller)?;
    layout::set_chrome_height(&app, height);
    Ok(())
}

#[tauri::command]
pub async fn ui_set_panel(caller: Webview, app: AppHandle, open: bool) -> Result<(), String> {
    ensure_ui(&caller)?;
    layout::set_panel_open(&app, open);
    Ok(())
}

/// Holt den Tastaturfokus in die Oberflaeche (z. B. fuer Strg+L aus einer Webseite heraus).
#[tauri::command]
pub async fn ui_focus(caller: Webview, app: AppHandle) -> Result<(), String> {
    ensure_ui(&caller)?;
    if let Some(Err(error)) = app.get_webview(UI_WEBVIEW).map(|view| view.set_focus()) {
        logging::warn("Fokus nicht setzbar", json!({ "ursache": error.to_string() }));
    }
    Ok(())
}

#[tauri::command]
pub async fn ui_toggle_fullscreen(caller: Webview, app: AppHandle) -> Result<(), String> {
    ensure_ui(&caller)?;
    layout::toggle_window_fullscreen(&app);
    Ok(())
}
