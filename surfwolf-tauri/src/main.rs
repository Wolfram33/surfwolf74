// Im Release-Build kein zusaetzliches Konsolenfenster unter Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod address;
mod blocklist;
mod bookmark_commands;
mod bookmarks;
mod bookmarks_io;
mod commands;
mod homograph;
mod layout;
mod logging;
mod menus;
#[cfg(windows)]
mod platform;
#[cfg(not(windows))]
#[path = "platform_other.rs"]
mod platform;
mod popup;
mod settings;
mod state;
mod tabs;
mod util;

use std::path::PathBuf;
use std::sync::{Mutex, RwLock};

use serde_json::json;
use tauri::{App, AppHandle, Manager, Window, WindowEvent};

use crate::state::{AppState, LayoutState, TabRegistry, MAIN_WINDOW};
use crate::util::lock;

/// Ordner, in denen die Python-Version ihre Lesezeichen abgelegt hat.
fn legacy_dirs(app: &App) -> Vec<PathBuf> {
    let beside_exe = std::env::current_exe().ok().and_then(|exe| exe.parent().map(PathBuf::from));
    let in_profile = app.path().config_dir().ok().map(|dir| dir.join("SurfWolf74"));
    beside_exe.into_iter().chain(in_profile).collect()
}

fn setup(app: &mut App) -> Result<(), Box<dyn std::error::Error>> {
    let paths = app.path();
    logging::init(paths.app_log_dir()?);
    let data_dir = paths.app_data_dir()?;
    std::fs::create_dir_all(&data_dir)?;

    let settings = settings::Settings::load(&data_dir);
    let saved_geometry = settings.window;
    let (bookmarks, notice) = bookmarks::BookmarkStore::load(&data_dir, &legacy_dirs(app));
    app.manage(AppState {
        blocklist: RwLock::new(blocklist::Blocklist::load(&data_dir)),
        data_dir,
        settings: Mutex::new(settings),
        bookmarks: Mutex::new(bookmarks),
        tabs: Mutex::new(TabRegistry::default()),
        layout: Mutex::new(LayoutState {
            chrome_height: layout::default_chrome_height(),
            panel_open: false,
            page_fullscreen: false,
        }),
        start_notice: Mutex::new(notice),
        popup: Mutex::new(None),
        geometry: Mutex::new(saved_geometry),
    });
    logging::info("Browser gestartet", json!({ "version": env!("CARGO_PKG_VERSION") }));
    layout::create_main_window(app.handle(), saved_geometry)?;
    Ok(())
}

/// Speichert Fensterposition und -groesse fuer den naechsten Start.
fn persist_geometry(app: &AppHandle) {
    let app_state = state::state(app);
    let geometry = *lock(&app_state.geometry);
    let mut settings = lock(&app_state.settings);
    settings.window = geometry;
    if let Err(message) = settings.save(&app_state.data_dir) {
        logging::warn("Fenstergröße nicht gespeichert", json!({ "meldung": message }));
    }
}

fn handle_window_event(window: &Window, event: &WindowEvent) {
    let app = window.app_handle();
    if window.label() == popup::POPUP_LABEL {
        if let WindowEvent::Focused(focused) = event {
            popup::hide_on_blur(app, *focused);
        }
        return;
    }
    if window.label() != MAIN_WINDOW {
        return;
    }
    match event {
        WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
            layout::remember_geometry(window);
            layout::apply(app);
        }
        WindowEvent::Moved(_) => layout::remember_geometry(window),
        WindowEvent::CloseRequested { .. } => persist_geometry(app),
        // Offene Popups sollen den Browser nicht am Beenden hindern.
        WindowEvent::Destroyed => app.exit(0),
        _ => {}
    }
}

fn main() {
    std::panic::set_hook(Box::new(|panic| {
        logging::error("Unerwarteter Fehler", json!({ "details": panic.to_string() }));
    }));
    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::app_init,
            commands::status_init,
            commands::status_show,
            commands::settings_update,
            commands::blocklist_add,
            commands::blocklist_remove,
            commands::ui_set_chrome_height,
            commands::ui_set_panel,
            commands::ui_focus,
            commands::ui_toggle_fullscreen,
            tabs::tab_open,
            tabs::tab_select,
            tabs::tab_close,
            tabs::tab_navigate,
            tabs::tab_command,
            menus::menu_show,
            popup::popup_show,
            popup::popup_data,
            popup::popup_resize,
            popup::popup_hide,
            popup::popup_action,
            bookmark_commands::bookmark_add,
            bookmark_commands::bookmark_add_folder,
            bookmark_commands::bookmark_update,
            bookmark_commands::bookmark_delete,
            bookmark_commands::bookmark_move,
            bookmark_commands::bookmark_sort,
            bookmark_commands::bookmark_unpack,
            bookmark_commands::bookmarks_import,
            bookmark_commands::bookmarks_export,
        ])
        .setup(setup)
        .on_menu_event(menus::handle_menu_event)
        .on_window_event(handle_window_event)
        .run(tauri::generate_context!());

    if let Err(error) = result {
        logging::error("Start fehlgeschlagen", json!({ "ursache": error.to_string() }));
        std::process::exit(1);
    }
}
