//! Embedded browser: a plain browser window whose page view sends all of its
//! traffic through the local Spidertron proxy.
//!
//! Each browser window holds two webviews. The toolbar (`browser-N-bar`) is a
//! local page with the address field and the navigation buttons. The page view
//! (`browser-N-page`) shows the remote site. Only the page view uses the proxy,
//! and it keeps its cookies and storage in a profile directory of its own, so the
//! Spidertron interface and the sites being explored never share state.
//!
//! The page view is a remote origin and has no capability, so pages loaded in it
//! cannot call any Spidertron command.

use crate::EmbeddedNodeState;
use serde::Serialize;
use std::sync::atomic::{AtomicU32, Ordering};
use tauri::webview::{NewWindowResponse, PageLoadEvent, WebviewBuilder};
use tauri::window::WindowBuilder;
use tauri::{
    AppHandle, LogicalPosition, LogicalSize, Manager, State, Url, Webview, WebviewUrl, Window,
    WindowEvent,
};

/// Height of the toolbar webview in logical pixels.
const BAR_HEIGHT: f64 = 46.0;
const HOME_URL: &str = "about:blank";

static NEXT_BROWSER: AtomicU32 = AtomicU32::new(1);

#[derive(Serialize)]
struct BarState<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    loading: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
}

/// Turns what was typed in the address field into a URL the page view may load.
///
/// A value without a scheme gets `https://`, or `http://` for a loopback or
/// private host, where a certificate is rare. Only `http` and `https` are loaded.
pub fn normalize_address(input: &str) -> Result<Url, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Enter an address".into());
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("An address cannot contain spaces".into());
    }
    let candidate = if text.contains("://") {
        text.to_string()
    } else {
        let host = text
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .rsplit_once('@')
            .map_or_else(|| text.split(['/', '?', '#']).next().unwrap_or(""), |(_, h)| h);
        let name = if host.starts_with('[') {
            host.split(']').next().unwrap_or(host).trim_start_matches('[')
        } else {
            host.split(':').next().unwrap_or(host)
        };
        let local = name == "localhost"
            || name.ends_with(".localhost")
            || name
                .parse::<std::net::IpAddr>()
                .map(|ip| match ip {
                    std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
                    std::net::IpAddr::V6(v6) => v6.is_loopback(),
                })
                .unwrap_or(false);
        format!("{}://{text}", if local { "http" } else { "https" })
    };
    let url = Url::parse(&candidate).map_err(|e| format!("Not a valid address: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("Only http and https addresses can be opened, not {}:", url.scheme()));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("The address has no host".into());
    }
    Ok(url)
}

fn push_state(app: &AppHandle, bar_label: &str, state: &BarState<'_>) {
    if let Some(bar) = app.get_webview(bar_label) {
        if let Ok(json) = serde_json::to_string(state) {
            let _ = bar.eval(format!("window.spidertronBrowserState && window.spidertronBrowserState({json})"));
        }
    }
}

fn layout(window: &Window, bar_label: &str, page_label: &str) {
    let Ok(size) = window.inner_size() else { return };
    let scale = window.scale_factor().unwrap_or(1.0);
    let size = size.to_logical::<f64>(scale);
    if let Some(bar) = window.app_handle().get_webview(bar_label) {
        let _ = bar.set_position(LogicalPosition::new(0.0, 0.0));
        let _ = bar.set_size(LogicalSize::new(size.width, BAR_HEIGHT));
    }
    if let Some(page) = window.app_handle().get_webview(page_label) {
        let _ = page.set_position(LogicalPosition::new(0.0, BAR_HEIGHT));
        let _ = page.set_size(LogicalSize::new(size.width, (size.height - BAR_HEIGHT).max(1.0)));
    }
}

/// The page view that belongs to the toolbar a command came from.
fn page_of(bar: &Webview) -> Result<Webview, String> {
    let label = bar
        .label()
        .strip_suffix("-bar")
        .filter(|base| base.starts_with("browser-"))
        .ok_or("This command is only available to a browser toolbar")?;
    bar.app_handle()
        .get_webview(&format!("{label}-page"))
        .ok_or_else(|| "The browser page is closed".to_string())
}

/// The intercepting proxy presents certificates signed by the Spidertron CA, which
/// the system does not trust, so the page view accepts the proxy's certificate.
/// Whether the real server's certificate is checked is the proxy's routing setting.
#[cfg(target_os = "linux")]
fn accept_proxy_certificates(page: &Webview) {
    let _ = page.with_webview(|platform| {
        use webkit2gtk::{TLSErrorsPolicy, WebViewExt, WebsiteDataManagerExt};
        if let Some(manager) = platform.inner().website_data_manager() {
            manager.set_tls_errors_policy(TLSErrorsPolicy::Ignore);
        }
    });
}

/// On Linux Tauri packs every webview of a window into one vertical GTK box and
/// gives each an equal share, ignoring the requested bounds. Pin the toolbar to
/// its height; the page view then takes the rest and follows window resizes.
#[cfg(target_os = "linux")]
fn pin_toolbar_height(bar: &Webview) {
    let _ = bar.with_webview(|platform| {
        use gtk::prelude::{BoxExt, Cast, WidgetExt};
        let widget = platform.inner();
        widget.set_size_request(-1, BAR_HEIGHT as i32);
        if let Some(parent) = widget.parent().and_then(|p| p.downcast::<gtk::Box>().ok()) {
            parent.set_child_packing(&widget, false, false, 0, gtk::PackType::Start);
        }
    });
}

#[cfg(not(target_os = "linux"))]
fn pin_toolbar_height(_bar: &Webview) {}

#[cfg(not(target_os = "linux"))]
fn accept_proxy_certificates(_page: &Webview) {}

/// Opens a browser window and returns its label.
///
/// Call this from any thread except the main one: creating the webviews waits for
/// the main thread.
pub fn open(app: &AppHandle, proxy_addr: &str, url: Option<&str>) -> Result<String, String> {
    let app = app.clone();
    let proxy_addr = proxy_addr.to_string();
    let start = match url.map(str::trim).filter(|u| !u.is_empty()) {
        Some(text) => normalize_address(text)?,
        None => Url::parse(HOME_URL).unwrap(),
    };
    let proxy = Url::parse(&format!("http://{proxy_addr}"))
        .map_err(|e| format!("The proxy address {proxy_addr} is not usable: {e}"))?;
    let profile = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("No application data directory: {e}"))?
        .join("browser-profile");
    std::fs::create_dir_all(&profile)
        .map_err(|e| format!("Cannot create {}: {e}", profile.display()))?;

    let n = NEXT_BROWSER.fetch_add(1, Ordering::SeqCst);
    let label = format!("browser-{n}");
    let bar_label = format!("{label}-bar");
    let page_label = format!("{label}-page");

    let window = WindowBuilder::new(&app, &label)
        .title("Spidertron Browser")
        .inner_size(1280.0, 860.0)
        .min_inner_size(480.0, 320.0)
        .build()
        .map_err(|e| format!("Cannot open a browser window: {e}"))?;

    let mut bar_url = String::from("browser.html?proxy=");
    bar_url.extend(url::form_urlencoded::byte_serialize(proxy_addr.as_bytes()));
    if start.as_str() != HOME_URL {
        bar_url.push_str("&url=");
        bar_url.extend(url::form_urlencoded::byte_serialize(start.as_str().as_bytes()));
    }
    let bar = WebviewBuilder::new(&bar_label, WebviewUrl::App(bar_url.into()));

    let nav_app = app.clone();
    let nav_bar = bar_label.clone();
    let load_bar = bar_label.clone();
    let title_bar = bar_label.clone();
    let title_window = label.clone();
    let popup_page = page_label.clone();
    let popup_app = app.clone();
    let mut page = WebviewBuilder::new(&page_label, WebviewUrl::External(start))
        .proxy_url(proxy)
        .data_directory(profile)
        .on_navigation(move |target| {
            let allowed = matches!(target.scheme(), "http" | "https" | "about" | "blob" | "data");
            if allowed && matches!(target.scheme(), "http" | "https") {
                push_state(&nav_app, &nav_bar, &BarState {
                    url: Some(target.as_str()), loading: Some(true), title: None,
                });
            }
            allowed
        })
        .on_page_load(move |webview, payload| {
            let url = payload.url().to_string();
            let shown = if url == HOME_URL { "" } else { url.as_str() };
            push_state(webview.app_handle(), &load_bar, &BarState {
                url: Some(shown),
                loading: Some(matches!(payload.event(), PageLoadEvent::Started)),
                title: None,
            });
        })
        .on_document_title_changed(move |webview, title| {
            let app = webview.app_handle();
            if let Some(window) = app.get_window(&title_window) {
                let shown = if title.is_empty() { "Spidertron Browser".to_string() }
                    else { format!("{title} — Spidertron Browser") };
                let _ = window.set_title(&shown);
            }
            push_state(app, &title_bar, &BarState { url: None, loading: None, title: Some(&title) });
        })
        // A link that asks for a new window opens in this page view instead, so the
        // request still goes through the proxy and the same profile.
        .on_new_window(move |target, _features| {
            if matches!(target.scheme(), "http" | "https") {
                if let Some(page) = popup_app.get_webview(&popup_page) {
                    let _ = page.navigate(target);
                }
            }
            NewWindowResponse::Deny
        });
    #[cfg(windows)]
    {
        // The first three switches are the ones Tauri sets when none are given.
        page = page.additional_browser_args(
            "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --ignore-certificate-errors",
        );
    }
    page = page.devtools(true);

    let scale = window.scale_factor().unwrap_or(1.0);
    let size = window
        .inner_size()
        .map(|s| s.to_logical::<f64>(scale))
        .unwrap_or(LogicalSize::new(1280.0, 860.0));
    let bar = window
        .add_child(bar, LogicalPosition::new(0.0, 0.0), LogicalSize::new(size.width, BAR_HEIGHT))
        .map_err(|e| format!("Cannot create the browser toolbar: {e}"))?;
    pin_toolbar_height(&bar);
    let page = window
        .add_child(
            page,
            LogicalPosition::new(0.0, BAR_HEIGHT),
            LogicalSize::new(size.width, (size.height - BAR_HEIGHT).max(1.0)),
        )
        .map_err(|e| format!("Cannot create the browser page: {e}"))?;
    accept_proxy_certificates(&page);

    let resize_window = window.clone();
    window.on_window_event(move |event| {
        if matches!(event, WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. }) {
            layout(&resize_window, &bar_label, &page_label);
        }
    });
    tracing::info!("opened embedded browser {label} through proxy {proxy_addr}");
    Ok(label)
}

#[tauri::command]
pub async fn open_browser(
    app: AppHandle,
    state: State<'_, EmbeddedNodeState>,
    url: Option<String>,
) -> Result<String, String> {
    open(&app, &state.connection.proxy_addr, url.as_deref())
}

#[tauri::command]
pub fn browser_navigate(webview: Webview, url: String) -> Result<String, String> {
    let page = page_of(&webview)?;
    let target = normalize_address(&url)?;
    let shown = target.to_string();
    page.navigate(target).map_err(|e| e.to_string())?;
    Ok(shown)
}

#[tauri::command]
pub fn browser_back(webview: Webview) -> Result<(), String> {
    page_of(&webview)?.eval("history.back()").map_err(|e| e.to_string())
}

#[tauri::command]
pub fn browser_forward(webview: Webview) -> Result<(), String> {
    page_of(&webview)?.eval("history.forward()").map_err(|e| e.to_string())
}

#[tauri::command]
pub fn browser_reload(webview: Webview) -> Result<(), String> {
    page_of(&webview)?.reload().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn browser_stop(webview: Webview) -> Result<(), String> {
    page_of(&webview)?.eval("window.stop()").map_err(|e| e.to_string())
}

#[tauri::command]
pub fn browser_devtools(webview: Webview) -> Result<(), String> {
    page_of(&webview)?.open_devtools();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::normalize_address;

    #[test]
    fn addresses_get_a_scheme_and_only_web_schemes_load() {
        for (input, expected) in [
            ("example.com", "https://example.com/"),
            ("  example.com/a?b=1#c ", "https://example.com/a?b=1#c"),
            ("http://example.com", "http://example.com/"),
            ("localhost:3000/x", "http://localhost:3000/x"),
            ("app.localhost", "http://app.localhost/"),
            ("127.0.0.1:8000", "http://127.0.0.1:8000/"),
            ("192.168.1.5/admin", "http://192.168.1.5/admin"),
            ("[::1]:9000", "http://[::1]:9000/"),
            ("8.8.8.8", "https://8.8.8.8/"),
            ("user@example.com/x", "https://user@example.com/x"),
            ("HTTPS://Example.COM/Path", "https://example.com/Path"),
        ] {
            assert_eq!(normalize_address(input).unwrap().as_str(), expected, "{input}");
        }
        for input in ["", "   ", "two words", "file:///etc/passwd", "javascript://x/%0aalert(1)",
            "tauri://localhost/", "ftp://example.com/", "https://", "a\tb"] {
            assert!(normalize_address(input).is_err(), "{input}");
        }
    }
}
