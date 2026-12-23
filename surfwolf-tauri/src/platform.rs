//! Anbindung an WebView2 (Windows): alles, was Tauri nicht selbst anbietet.
//!
//! Anfragen sperren, Privatsphaere-Header, Verlauf, Statustext, Kontextmenue,
//! Vollbild und Tastenkuerzel. Alle Rueckrufe laufen auf dem Hauptthread.

use std::rc::Rc;

use tauri::{AppHandle, Manager, Url, Webview};
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{
    take_pwstr, AcceleratorKeyPressedEventHandler, ContainsFullScreenElementChangedEventHandler,
    ContextMenuRequestedEventHandler, CustomItemSelectedEventHandler, HistoryChangedEventHandler,
    SourceChangedEventHandler, StatusBarTextChangedEventHandler, WebResourceRequestedEventHandler,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL, VK_MENU, VK_SHIFT};
use windows_core::{Interface, Result as ComResult, BOOL, HSTRING, PWSTR};

use crate::address::effective_host;
use crate::blocklist::{is_tracker, TRACKER_PATTERNS};
use crate::state::{send_action, state};
use crate::{layout, logging, tabs};

const MAX_MENU_TEXT_CHARS: usize = 40;

#[derive(Clone, Copy)]
pub enum HistoryAction {
    Back,
    Forward,
    Stop,
}

struct TabContext {
    app: AppHandle,
    label: String,
    strict: bool,
}

unsafe fn read_string(read: impl FnOnce(*mut PWSTR) -> ComResult<()>) -> ComResult<String> {
    let mut value = PWSTR::null();
    read(&mut value)?;
    Ok(take_pwstr(value))
}

unsafe fn read_bool(read: impl FnOnce(*mut BOOL) -> ComResult<()>) -> ComResult<bool> {
    let mut value = BOOL::default();
    read(&mut value)?;
    Ok(value.as_bool())
}

/// Fuehrt eine Aktion mit dem WebView2-Kern eines Tabs auf dem Hauptthread aus.
fn with_core(webview: &Webview, what: &'static str, action: impl FnOnce(ICoreWebView2) -> ComResult<()> + Send + 'static) {
    let result = webview.with_webview(move |platform| {
        // SAFETY: Der Controller gehoert zu dieser lebenden WebView; der Aufruf laeuft auf dem Hauptthread.
        let outcome = unsafe { platform.controller().CoreWebView2() }.and_then(action);
        if let Err(error) = outcome {
            logging::failure(what, error);
        }
    });
    if let Err(error) = result {
        logging::failure(what, error);
    }
}

/// Filter, der nur Anfragen an eine gesperrte Domain an den Pruefer weiterreicht.
/// Der Pruefer entscheidet danach anhand des echten Hostnamens.
fn block_filter(domain: &str) -> HSTRING {
    HSTRING::from(format!("*://*{domain}/*"))
}

pub fn sync_block_filter(app: &AppHandle, domain: &str, add: bool) {
    for webview in tabs::tab_webviews(app) {
        let filter = block_filter(domain);
        with_core(&webview, "Sperrfilter nicht aktualisierbar", move |core| unsafe {
            if add {
                core.AddWebResourceRequestedFilter(&filter, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
            } else {
                core.RemoveWebResourceRequestedFilter(&filter, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
            }
        });
    }
}

pub fn set_script_enabled(webview: &Webview, enabled: bool) {
    with_core(webview, "JavaScript nicht umschaltbar", move |core| unsafe {
        core.Settings()?.SetIsScriptEnabled(enabled)
    });
}

pub fn navigate_history(webview: &Webview, action: HistoryAction) {
    with_core(webview, "Verlauf nicht nutzbar", move |core| unsafe {
        match action {
            HistoryAction::Back => core.GoBack(),
            HistoryAction::Forward => core.GoForward(),
            HistoryAction::Stop => core.Stop(),
        }
    });
}

/// Richtet einen frisch angelegten Tab ein.
pub fn configure_tab(webview: &Webview, strict: bool) {
    let app = webview.app_handle().clone();
    let blocked = state(&app)
        .blocklist
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .list();
    let context = TabContext { app, label: webview.label().to_string(), strict };
    let result = webview.with_webview(move |platform| {
        let context = Rc::new(context);
        // SAFETY: Controller und Umgebung gehoeren zu dieser lebenden WebView; Hauptthread.
        let outcome = unsafe { install(&platform.controller(), &platform.environment(), &context, &blocked) };
        if let Err(error) = outcome {
            logging::failure("Tab nicht vollständig eingerichtet", error);
        }
    });
    if let Err(error) = result {
        logging::failure("Tab nicht einrichtbar", error);
    }
}

unsafe fn install(
    controller: &ICoreWebView2Controller,
    environment: &ICoreWebView2Environment,
    context: &Rc<TabContext>,
    blocked: &[String],
) -> ComResult<()> {
    let core = controller.CoreWebView2()?;
    install_request_guard(&core, environment, context, blocked)?;
    install_location_reports(&core, context)?;
    install_fullscreen(&core, context)?;
    install_shortcuts(controller, context)?;
    // Die folgenden Teile brauchen neuere WebView2-Versionen; fehlen sie, laeuft der Tab trotzdem.
    if let Err(error) = install_status_text(&core, context) {
        logging::failure("Statustext nicht verfügbar", error);
    }
    if let Err(error) = install_context_menu(&core, environment, context) {
        logging::failure("Kontextmenü nicht erweiterbar", error);
    }
    if let Err(error) = set_tracking_prevention(&core, context.strict) {
        logging::failure("Tracking-Schutz nicht einstellbar", error);
    }
    Ok(())
}

/// Sperrt Anfragen an gesperrte Websites und (strikt) an Tracker; setzt bei
/// Seitenaufrufen die Header "Nicht verfolgen" (DNT) und Global Privacy Control.
/// Die Filter sind bewusst eng: Nur passende Anfragen kosten den Umweg ueber die App.
unsafe fn install_request_guard(
    core: &ICoreWebView2,
    environment: &ICoreWebView2Environment,
    context: &Rc<TabContext>,
    blocked: &[String],
) -> ComResult<()> {
    core.AddWebResourceRequestedFilter(&HSTRING::from("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT)?;
    for domain in blocked {
        core.AddWebResourceRequestedFilter(&block_filter(domain), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?;
    }
    if context.strict {
        for pattern in TRACKER_PATTERNS {
            let filter = HSTRING::from(format!("*{pattern}*"));
            core.AddWebResourceRequestedFilter(&filter, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?;
        }
    }
    let context = context.clone();
    let environment = environment.clone();
    let handler = WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let request = args.Request()?;
        let Ok(url) = Url::parse(&read_string(|value| request.Uri(value))?) else {
            return Ok(());
        };
        let host = url.host_str().unwrap_or_default();
        if state(&context.app).is_blocked(host) || (context.strict && is_tracker(&url)) {
            let response = environment.CreateWebResourceResponse(None, 403, &HSTRING::from("Blocked"), &HSTRING::new())?;
            return args.SetResponse(&response);
        }
        let mut kind = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
        args.ResourceContext(&mut kind)?;
        if kind == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
            let headers = request.Headers()?;
            headers.SetHeader(&HSTRING::from("DNT"), &HSTRING::from("1"))?;
            headers.SetHeader(&HSTRING::from("Sec-GPC"), &HSTRING::from("1"))?;
        }
        Ok(())
    }));
    core.add_WebResourceRequested(&handler, &mut 0)
}

unsafe fn forward_location(core: &ICoreWebView2, context: &TabContext) -> ComResult<()> {
    let source = read_string(|value| core.Source(value))?;
    let can_back = read_bool(|value| core.CanGoBack(value))?;
    let can_forward = read_bool(|value| core.CanGoForward(value))?;
    tabs::report_location(&context.app, &context.label, &source, can_back, can_forward);
    Ok(())
}

/// Meldet Adresswechsel auch dann, wenn eine Seite ohne Neuladen navigiert (z. B. x.com).
unsafe fn install_location_reports(core: &ICoreWebView2, context: &Rc<TabContext>) -> ComResult<()> {
    let for_history = context.clone();
    let history = HistoryChangedEventHandler::create(Box::new(move |core, _| match core {
        Some(core) => forward_location(&core, &for_history),
        None => Ok(()),
    }));
    core.add_HistoryChanged(&history, &mut 0)?;
    let for_source = context.clone();
    let source = SourceChangedEventHandler::create(Box::new(move |core, _| match core {
        Some(core) => forward_location(&core, &for_source),
        None => Ok(()),
    }));
    core.add_SourceChanged(&source, &mut 0)
}

/// Linkziel unter dem Mauszeiger fuer die eigene Statusleiste.
unsafe fn install_status_text(core: &ICoreWebView2, context: &Rc<TabContext>) -> ComResult<()> {
    let context = context.clone();
    let handler = StatusBarTextChangedEventHandler::create(Box::new(move |core, _| {
        let Some(core) = core else {
            return Ok(());
        };
        let core = core.cast::<ICoreWebView2_12>()?;
        let text = read_string(|value| core.StatusBarText(value))?;
        tabs::report_status_text(&context.app, &text);
        Ok(())
    }));
    core.cast::<ICoreWebView2_12>()?.add_StatusBarTextChanged(&handler, &mut 0)
}

unsafe fn install_fullscreen(core: &ICoreWebView2, context: &Rc<TabContext>) -> ComResult<()> {
    let context = context.clone();
    let handler = ContainsFullScreenElementChangedEventHandler::create(Box::new(move |core, _| {
        let Some(core) = core else {
            return Ok(());
        };
        let fullscreen = read_bool(|value| core.ContainsFullScreenElement(value))?;
        layout::set_fullscreen(&context.app, fullscreen, true);
        Ok(())
    }));
    core.add_ContainsFullScreenElementChanged(&handler, &mut 0)
}

unsafe fn set_tracking_prevention(core: &ICoreWebView2, strict: bool) -> ComResult<()> {
    let level = if strict {
        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_STRICT
    } else {
        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED
    };
    core.cast::<ICoreWebView2_13>()?
        .Profile()?
        .cast::<ICoreWebView2Profile3>()?
        .SetPreferredTrackingPreventionLevel(level)
}

fn shorten(text: &str) -> String {
    let single_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= MAX_MENU_TEXT_CHARS {
        return single_line;
    }
    let cut: String = single_line.chars().take(MAX_MENU_TEXT_CHARS).collect();
    format!("{cut}…")
}

/// Eigene Eintraege fuer das Rechtsklick-Menue einer Webseite: (Text, Aktion, Argument).
unsafe fn context_menu_entries(
    target: &ICoreWebView2ContextMenuTarget,
    context: &TabContext,
) -> ComResult<Vec<(String, &'static str, String)>> {
    let mut entries = Vec::new();
    if read_bool(|value| target.HasLinkUri(value))? {
        let link = read_string(|value| target.LinkUri(value))?;
        entries.push(("Link in neuem Tab öffnen".to_string(), "open-tab-background", link));
    }
    if read_bool(|value| target.HasSelection(value))? {
        let selection = read_string(|value| target.SelectionText(value))?;
        if !selection.trim().is_empty() {
            entries.push((format!("Mit DuckDuckGo suchen: „{}“", shorten(&selection)), "search", selection));
        }
    }
    let page = read_string(|value| target.PageUri(value))?;
    let host = Url::parse(&page).ok().as_ref().and_then(effective_host);
    if let Some(host) = host {
        if state(&context.app).is_blocked(&host) {
            entries.push((format!("Website entsperren: {host}"), "unblock-site", host));
        } else {
            entries.push((format!("Website sperren: {host}"), "block-site", host));
        }
        entries.push(("Quelltext anzeigen".to_string(), "view-source", page));
    }
    Ok(entries)
}

/// Ergaenzt das Standardmenue von WebView2 (Kopieren, Bild speichern, Untersuchen …)
/// um die SurfWolf-Eintraege, statt es zu ersetzen.
unsafe fn install_context_menu(
    core: &ICoreWebView2,
    environment: &ICoreWebView2Environment,
    context: &Rc<TabContext>,
) -> ComResult<()> {
    let environment = environment.cast::<ICoreWebView2Environment9>()?;
    let context = context.clone();
    let handler = ContextMenuRequestedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let entries = context_menu_entries(&args.ContextMenuTarget()?, &context)?;
        let items = args.MenuItems()?;
        let mut position = 0;
        items.Count(&mut position)?;
        let separator = environment.CreateContextMenuItem(&HSTRING::new(), None, COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_SEPARATOR)?;
        items.InsertValueAtIndex(position, &separator)?;
        for (text, action, arg) in entries {
            position += 1;
            let item = environment.CreateContextMenuItem(&HSTRING::from(text), None, COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND)?;
            let app = context.app.clone();
            let selected = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
                send_action(&app, action, Some(arg.clone()));
                Ok(())
            }));
            item.add_CustomItemSelected(&selected, &mut 0)?;
            items.InsertValueAtIndex(position, &item)?;
        }
        Ok(())
    }));
    core.cast::<ICoreWebView2_11>()?.add_ContextMenuRequested(&handler, &mut 0)
}

/// Browser-Tastenkuerzel, die auch gelten muessen, wenn die Webseite den Fokus hat.
/// Die Tabelle fuer die eigene Oberflaeche steht in ui/js/shortcuts.js.
fn shortcut_action(key: u32, ctrl: bool, shift: bool, alt: bool) -> Option<(&'static str, Option<String>)> {
    let action = match (ctrl, shift, alt, key) {
        (true, false, false, 0x54) => "new-tab",                           // T
        (true, true, false, 0x54) => "reopen-tab",
        (true, false, false, 0x57 | 0x73) => "close-tab",                  // W, F4
        (true, false, false, 0x4C) | (false, false, true, 0x44) | (false, false, false, 0x75) => "focus-address", // L, Alt+D, F6
        (true, false, false, 0x09) => "next-tab",                          // Tab
        (true, true, false, 0x09) => "prev-tab",
        (true, false, false, 0x44) => "bookmark-page",                     // D
        (true, true, false, 0x4F) => "bookmarks-manager",                  // O
        (true, true, false, 0x42) => "toggle-bookmarks-bar",               // B
        (true, false, false, 0x45) => "external",                          // E
        (true, false, false, 0x55) => "view-source",                       // U
        (false, false, false, 0x7A) => "fullscreen",                       // F11
        (false, false, true, 0x24) => "home",                              // Alt+Pos1
        (true, _, false, 0xBB | 0x6B) => "zoom-in",                        // Plus
        (true, false, false, 0xBD | 0x6D) => "zoom-out",                   // Minus
        (true, false, false, 0x30 | 0x60) => "zoom-reset",                 // 0
        (true, false, false, 0x31..=0x39) => return Some(("tab-number", Some((key - 0x30).to_string()))),
        _ => return None,
    };
    Some((action, None))
}

unsafe fn install_shortcuts(controller: &ICoreWebView2Controller, context: &Rc<TabContext>) -> ComResult<()> {
    let context = context.clone();
    let handler = AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut kind = COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN;
        args.KeyEventKind(&mut kind)?;
        let is_key_down = kind == COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN || kind == COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN;
        let mut status = COREWEBVIEW2_PHYSICAL_KEY_STATUS::default();
        args.PhysicalKeyStatus(&mut status)?;
        // Gehaltene Tasten wiederholen sich; ein Kuerzel soll nur einmal ausloesen.
        if !is_key_down || status.WasKeyDown.as_bool() {
            return Ok(());
        }
        let mut key = 0;
        args.VirtualKey(&mut key)?;
        let pressed = |virtual_key: u16| GetKeyState(i32::from(virtual_key)) < 0;
        let found = shortcut_action(key, pressed(VK_CONTROL.0), pressed(VK_SHIFT.0), pressed(VK_MENU.0));
        if let Some((action, arg)) = found {
            args.SetHandled(true)?;
            send_action(&context.app, action, arg);
        }
        Ok(())
    }));
    controller.add_AcceleratorKeyPressed(&handler, &mut 0)
}
