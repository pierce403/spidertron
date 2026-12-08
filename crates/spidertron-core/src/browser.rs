//! Browser-session helpers that need no browser: the compact element tree built from a raw
//! DOM walk, and keyboard key parsing for `press`.
//!
//! The page-side collector returns elements in document order with a stable reference
//! (`e12`) per element. [`build_snapshot_tree`] keeps what an operator or agent acts on —
//! interactive controls, headings, landmarks, images, table and list structure, and visible
//! text — and attaches each kept element to its nearest kept ancestor.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// One element as the page-side collector reports it.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RawElement {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub parent: Option<String>,
    pub tag: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
    /// Text of the element's own text-node children, whitespace collapsed.
    #[serde(default)]
    pub text: String,
    /// Text of associated labels (`aria-labelledby`, `<label>`).
    #[serde(default)]
    pub label: String,
    /// Rendered text of the whole subtree, for roles named by their content.
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub visible: bool,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub checked: Option<bool>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub editable: bool,
    /// An inline handler or pointer cursor suggests the element reacts to clicks.
    #[serde(default)]
    pub clickable: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SnapshotNode {
    #[serde(rename = "ref")]
    pub reference: String,
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    pub interactive: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<SnapshotNode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotTree {
    pub nodes: Vec<SnapshotNode>,
    /// The tree as indented lines: `- button "Save" [ref=e7]`.
    pub text: String,
    pub node_count: usize,
    pub interactive_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SnapshotLimits {
    pub max_nodes: usize,
    pub max_name_chars: usize,
    pub max_text_bytes: usize,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self { max_nodes: 1500, max_name_chars: 160, max_text_bytes: 96 * 1024 }
    }
}

const INTERACTIVE_ROLES: &[&str] = &[
    "button", "link", "checkbox", "radio", "textbox", "searchbox", "combobox", "listbox", "option",
    "slider", "spinbutton", "switch", "tab", "menuitem", "menuitemcheckbox", "menuitemradio", "treeitem",
];

const STRUCTURAL_ROLES: &[&str] = &[
    "heading", "img", "navigation", "main", "banner", "contentinfo", "complementary", "form", "dialog",
    "alertdialog", "alert", "status", "table", "row", "cell", "columnheader", "rowheader", "list",
    "listitem", "iframe", "group", "tablist", "tabpanel", "menu", "menubar", "progressbar", "meter",
    "article", "region", "toolbar", "tree", "grid", "gridcell",
];

/// Roles whose accessible name comes from their rendered content.
const NAME_FROM_CONTENT: &[&str] = &[
    "button", "link", "heading", "option", "tab", "menuitem", "menuitemcheckbox", "menuitemradio",
    "treeitem", "cell", "columnheader", "rowheader", "gridcell", "switch", "checkbox", "radio",
];

fn collapse(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.chars().count() > max_chars {
            break;
        }
    }
    if out.chars().count() > max_chars {
        let mut cut: String = out.chars().take(max_chars).collect();
        cut.push('…');
        cut
    } else {
        out
    }
}

/// The ARIA role an element has without an explicit `role` attribute.
pub fn implicit_role(tag: &str, attrs: &BTreeMap<String, String>) -> Option<&'static str> {
    let attr = |name: &str| attrs.get(name).map(|v| v.as_str());
    Some(match tag {
        "a" | "area" if attrs.contains_key("href") => "link",
        "button" | "summary" => "button",
        "input" => match attr("type").unwrap_or("text").to_ascii_lowercase().as_str() {
            "checkbox" => "checkbox",
            "radio" => "radio",
            "submit" | "button" | "reset" | "image" => "button",
            "range" => "slider",
            "number" => "spinbutton",
            "search" => "searchbox",
            "hidden" | "file" | "color" => return None,
            _ => "textbox",
        },
        "textarea" => "textbox",
        "select" => {
            let multiple = attrs.contains_key("multiple");
            let size = attr("size").and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            if multiple || size > 1 { "listbox" } else { "combobox" }
        }
        "option" => "option",
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => "heading",
        "img" => match attr("alt") {
            Some(alt) if alt.trim().is_empty() => return None,
            _ => "img",
        },
        "nav" => "navigation",
        "main" => "main",
        "header" => "banner",
        "footer" => "contentinfo",
        "aside" => "complementary",
        "form" => "form",
        "dialog" => "dialog",
        "ul" | "ol" | "menu" => "list",
        "li" => "listitem",
        "table" => "table",
        "tr" => "row",
        "td" => "cell",
        "th" => "columnheader",
        "fieldset" | "details" | "optgroup" => "group",
        "iframe" => "iframe",
        "progress" => "progressbar",
        "meter" => "meter",
        "output" => "status",
        "article" => "article",
        _ => return None,
    })
}

fn role_of(el: &RawElement) -> Option<String> {
    if let Some(explicit) = el.attrs.get("role").and_then(|r| r.split_whitespace().next()) {
        let explicit = explicit.to_ascii_lowercase();
        if explicit == "presentation" || explicit == "none" {
            return None;
        }
        return Some(explicit);
    }
    implicit_role(&el.tag, &el.attrs).map(str::to_string)
}

fn accessible_name(el: &RawElement, role: Option<&str>, max: usize) -> String {
    let attr = |name: &str| el.attrs.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
    if let Some(v) = attr("aria-label") {
        return collapse(v, max);
    }
    if !el.label.trim().is_empty() {
        return collapse(&el.label, max);
    }
    if matches!(el.tag.as_str(), "img" | "area") || (el.tag == "input" && attr("type") == Some("image")) {
        if let Some(v) = attr("alt") {
            return collapse(v, max);
        }
    }
    if el.tag == "input" {
        let kind = attr("type").unwrap_or("text").to_ascii_lowercase();
        if matches!(kind.as_str(), "submit" | "button" | "reset") {
            if let Some(v) = el.value.as_deref().filter(|v| !v.trim().is_empty()) {
                return collapse(v, max);
            }
            return match kind.as_str() { "submit" => "Submit".into(), "reset" => "Reset".into(), _ => String::new() };
        }
    }
    if role.is_some_and(|r| NAME_FROM_CONTENT.contains(&r)) {
        let content = if el.content.trim().is_empty() { &el.text } else { &el.content };
        if !content.trim().is_empty() {
            return collapse(content, max);
        }
    }
    for name in ["title", "placeholder"] {
        if let Some(v) = attr(name) {
            return collapse(v, max);
        }
    }
    String::new()
}

struct Arena {
    node: SnapshotNode,
    parent: Option<usize>,
}

#[derive(Clone, Copy, Default)]
struct Inherited {
    kept: Option<usize>,
    aria_hidden: bool,
    /// The nearest kept ancestor took its name from this text, so plain text below repeats it.
    named_by_content: bool,
}

/// Build the compact element tree. Elements must be in document order with parents first, as
/// the collector emits them; an element whose parent is unknown attaches at the root.
pub fn build_snapshot_tree(raw: &[RawElement], limits: SnapshotLimits) -> SnapshotTree {
    let mut info: HashMap<&str, Inherited> = HashMap::with_capacity(raw.len());
    let mut arena: Vec<Arena> = Vec::new();
    let mut truncated = false;
    for el in raw {
        let parent = el.parent.as_deref().and_then(|p| info.get(p).copied()).unwrap_or_default();
        if parent.aria_hidden || el.attrs.get("aria-hidden").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            info.insert(&el.reference, Inherited { aria_hidden: true, ..parent });
            continue;
        }
        let role = role_of(el);
        let tabbable = el.attrs.get("tabindex").and_then(|t| t.trim().parse::<i32>().ok()).is_some_and(|t| t >= 0);
        let interactive = role.as_deref().is_some_and(|r| INTERACTIVE_ROLES.contains(&r))
            || el.editable || el.clickable || tabbable;
        let structural = role.as_deref().is_some_and(|r| STRUCTURAL_ROLES.contains(&r));
        let own_text = collapse(&el.text, limits.max_name_chars);
        let text_node = !own_text.is_empty() && !parent.named_by_content;
        let keep = el.visible && (interactive || structural || text_node);
        if !keep {
            info.insert(&el.reference, parent);
            continue;
        }
        if arena.len() >= limits.max_nodes {
            truncated = true;
            break;
        }
        let role_name = role.clone().unwrap_or_else(|| if interactive { "generic".into() } else { "text".into() });
        let mut name = accessible_name(el, role.as_deref(), limits.max_name_chars);
        if name.is_empty() && (role.is_none() || role_name == "generic") {
            name = own_text.clone();
        }
        let aria_bool = |attr: &str| el.attrs.get(attr).and_then(|v| match v.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        });
        let checked = el.checked.or_else(|| aria_bool("aria-checked")).or_else(|| aria_bool("aria-selected").filter(|_| role_name == "tab"));
        let level = if role_name == "heading" {
            el.attrs.get("aria-level").and_then(|v| v.parse::<u8>().ok())
                .or_else(|| el.tag.strip_prefix('h').and_then(|n| n.parse::<u8>().ok()))
        } else {
            None
        };
        let node = SnapshotNode {
            reference: el.reference.clone(),
            role: role_name.clone(),
            name,
            tag: el.tag.clone(),
            value: el.value.as_ref().map(|v| collapse(v, limits.max_name_chars)),
            checked,
            disabled: el.disabled || aria_bool("aria-disabled") == Some(true),
            level,
            href: if role_name == "link" { el.attrs.get("href").map(|h| h.chars().take(300).collect()) } else { None },
            interactive,
            children: Vec::new(),
        };
        arena.push(Arena { node, parent: parent.kept });
        let idx = arena.len() - 1;
        info.insert(&el.reference, Inherited {
            kept: Some(idx),
            aria_hidden: false,
            named_by_content: parent.named_by_content || NAME_FROM_CONTENT.contains(&role_name.as_str()),
        });
    }
    let node_count = arena.len();
    let interactive_count = arena.iter().filter(|a| a.node.interactive).count();
    // Children always follow their parent in the arena, so attaching from the end builds the
    // tree in one pass while preserving document order.
    let mut children: Vec<Vec<SnapshotNode>> = vec![Vec::new(); arena.len()];
    let mut roots = Vec::new();
    for (idx, item) in arena.into_iter().enumerate().rev() {
        let mut node = item.node;
        node.children = std::mem::take(&mut children[idx]);
        node.children.reverse();
        match item.parent {
            Some(p) => children[p].push(node),
            None => roots.push(node),
        }
    }
    roots.reverse();
    let mut text = String::new();
    for node in &roots {
        if !render(node, 0, &mut text, limits.max_text_bytes) {
            truncated = true;
            break;
        }
    }
    SnapshotTree { nodes: roots, text, node_count, interactive_count, truncated }
}

fn render(node: &SnapshotNode, depth: usize, out: &mut String, max: usize) -> bool {
    let mut line = format!("{}- {}", "  ".repeat(depth.min(40)), node.role);
    if node.role == "text" {
        line.push_str(&format!(": {}", serde_json::to_string(&node.name).unwrap_or_default()));
    } else if !node.name.is_empty() {
        line.push_str(&format!(" {}", serde_json::to_string(&node.name).unwrap_or_default()));
    }
    line.push_str(&format!(" [ref={}]", node.reference));
    if let Some(level) = node.level {
        line.push_str(&format!(" [level={level}]"));
    }
    match node.checked {
        Some(true) => line.push_str(" [checked]"),
        Some(false) if matches!(node.role.as_str(), "checkbox" | "radio" | "switch" | "menuitemcheckbox") => line.push_str(" [unchecked]"),
        _ => {}
    }
    if node.disabled {
        line.push_str(" [disabled]");
    }
    if let Some(v) = &node.value {
        line.push_str(&format!(" value={}", serde_json::to_string(v).unwrap_or_default()));
    }
    if let Some(h) = &node.href {
        line.push_str(&format!(" -> {h}"));
    }
    line.push('\n');
    if out.len() + line.len() > max {
        return false;
    }
    out.push_str(&line);
    node.children.iter().all(|c| render(c, depth + 1, out, max))
}

/// A key press for CDP `Input.dispatchKeyEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyPress {
    pub key: String,
    pub code: String,
    pub key_code: u32,
    /// Text the key inserts, if any (`"\r"` for Enter).
    pub text: Option<String>,
    /// CDP modifier bits: Alt 1, Ctrl 2, Meta 4, Shift 8.
    pub modifiers: u32,
}

/// Parse `Enter`, `Tab`, `a`, `Control+a`, `Shift+ArrowDown` and similar.
pub fn parse_key_combo(input: &str) -> Result<KeyPress, String> {
    let input = input.trim();
    if input.is_empty() || input.len() > 64 {
        return Err("key must be 1 to 64 characters".into());
    }
    let parts: Vec<&str> = if input == "+" { vec!["+"] } else { input.split('+').collect() };
    let (key_part, mods) = parts.split_last().ok_or("empty key")?;
    let mut modifiers = 0;
    for m in mods {
        modifiers |= match m.to_ascii_lowercase().as_str() {
            "alt" | "option" => 1,
            "control" | "ctrl" => 2,
            "meta" | "cmd" | "command" => 4,
            "shift" => 8,
            other => return Err(format!("unknown modifier `{other}`")),
        };
    }
    let named = |key: &str, code: &str, key_code: u32, text: Option<&str>| KeyPress {
        key: key.into(), code: code.into(), key_code, text: text.map(str::to_string), modifiers,
    };
    let key = match key_part.to_ascii_lowercase().as_str() {
        "enter" | "return" => named("Enter", "Enter", 13, Some("\r")),
        "tab" => named("Tab", "Tab", 9, None),
        "escape" | "esc" => named("Escape", "Escape", 27, None),
        "backspace" => named("Backspace", "Backspace", 8, None),
        "delete" | "del" => named("Delete", "Delete", 46, None),
        "space" => named(" ", "Space", 32, Some(" ")),
        "arrowup" | "up" => named("ArrowUp", "ArrowUp", 38, None),
        "arrowdown" | "down" => named("ArrowDown", "ArrowDown", 40, None),
        "arrowleft" | "left" => named("ArrowLeft", "ArrowLeft", 37, None),
        "arrowright" | "right" => named("ArrowRight", "ArrowRight", 39, None),
        "home" => named("Home", "Home", 36, None),
        "end" => named("End", "End", 35, None),
        "pageup" => named("PageUp", "PageUp", 33, None),
        "pagedown" => named("PageDown", "PageDown", 34, None),
        _ => {
            let mut chars = key_part.chars();
            let (Some(c), None) = (chars.next(), chars.next()) else {
                return Err(format!("unknown key `{key_part}`; use a single character or a key name such as Enter, Tab, Escape, ArrowDown"));
            };
            let (code, key_code) = if c.is_ascii_alphabetic() {
                (format!("Key{}", c.to_ascii_uppercase()), c.to_ascii_uppercase() as u32)
            } else if c.is_ascii_digit() {
                (format!("Digit{c}"), c as u32)
            } else {
                (String::new(), 0)
            };
            let text = if modifiers & (2 | 4) != 0 { None } else { Some(c.to_string()) };
            KeyPress { key: c.to_string(), code, key_code, text, modifiers }
        }
    };
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(reference: &str, parent: Option<&str>, tag: &str) -> RawElement {
        RawElement { reference: reference.into(), parent: parent.map(str::to_string), tag: tag.into(), visible: true, ..Default::default() }
    }

    fn with(mut e: RawElement, f: impl FnOnce(&mut RawElement)) -> RawElement {
        f(&mut e);
        e
    }

    #[test]
    fn keeps_controls_and_text_and_attaches_to_nearest_kept_ancestor() {
        let raw = vec![
            el("e1", None, "body"),
            with(el("e2", Some("e1"), "div"), |e| e.text = "  Welcome   back ".into()),
            el("e3", Some("e1"), "form"),
            el("e4", Some("e3"), "div"),
            with(el("e5", Some("e4"), "input"), |e| { e.attrs.insert("type".into(), "email".into()); e.label = "Email".into(); e.value = Some("a@b".into()); }),
            with(el("e6", Some("e4"), "button"), |e| { e.text = "Sign in".into(); e.content = "Sign in".into(); }),
            with(el("e7", Some("e6"), "span"), |e| e.text = "Sign in".into()),
            with(el("e8", Some("e1"), "a"), |e| { e.attrs.insert("href".into(), "/about".into()); e.content = "About us".into(); }),
            with(el("e9", Some("e1"), "h2"), |e| { e.text = "Products".into(); e.content = "Products".into(); }),
        ];
        let tree = build_snapshot_tree(&raw, SnapshotLimits::default());
        assert_eq!(tree.nodes.len(), 4, "{}", tree.text);
        assert_eq!(tree.nodes[0].role, "text");
        assert_eq!(tree.nodes[0].name, "Welcome back");
        let form = &tree.nodes[1];
        assert_eq!((form.role.as_str(), form.reference.as_str()), ("form", "e3"));
        assert_eq!(form.children.len(), 2);
        assert_eq!(form.children[0].role, "textbox");
        assert_eq!(form.children[0].name, "Email");
        assert_eq!(form.children[0].value.as_deref(), Some("a@b"));
        let button = &form.children[1];
        assert_eq!((button.role.as_str(), button.name.as_str()), ("button", "Sign in"));
        assert!(button.children.is_empty(), "text named by the button is not repeated");
        assert_eq!(tree.nodes[2].href.as_deref(), Some("/about"));
        assert_eq!(tree.nodes[3].level, Some(2));
        assert_eq!(tree.interactive_count, 3);
        assert!(tree.text.contains("- button \"Sign in\" [ref=e6]"));
        assert!(tree.text.contains("  - textbox \"Email\" [ref=e5] value=\"a@b\""));
        assert!(tree.text.contains("- heading \"Products\" [ref=e9] [level=2]"));
    }

    #[test]
    fn hidden_and_aria_hidden_subtrees_are_dropped_but_visible_children_reparent() {
        let raw = vec![
            el("e1", None, "main"),
            with(el("e2", Some("e1"), "div"), |e| e.visible = false),
            with(el("e3", Some("e2"), "button"), |e| { e.visible = false; e.content = "Hidden".into(); }),
            with(el("e4", Some("e1"), "div"), |e| { e.attrs.insert("aria-hidden".into(), "true".into()); }),
            with(el("e5", Some("e4"), "button"), |e| e.content = "Decor".into()),
            with(el("e6", Some("e1"), "div"), |e| { e.attrs.insert("role".into(), "presentation".into()); }),
            with(el("e7", Some("e6"), "div"), |e| { e.clickable = true; e.text = "Open menu".into(); }),
            with(el("e8", Some("e1"), "input"), |e| { e.attrs.insert("type".into(), "checkbox".into()); e.checked = Some(false); e.label = "Remember".into(); }),
        ];
        let tree = build_snapshot_tree(&raw, SnapshotLimits::default());
        let main = &tree.nodes[0];
        assert_eq!(main.role, "main");
        let refs: Vec<&str> = main.children.iter().map(|c| c.reference.as_str()).collect();
        assert_eq!(refs, vec!["e7", "e8"], "{}", tree.text);
        assert_eq!(main.children[0].role, "generic");
        assert_eq!(main.children[0].name, "Open menu");
        assert!(tree.text.contains("checkbox \"Remember\" [ref=e8] [unchecked]"));
    }

    #[test]
    fn roles_names_and_bounds() {
        let mut attrs = BTreeMap::new();
        attrs.insert("type".to_string(), "submit".to_string());
        assert_eq!(implicit_role("input", &attrs), Some("button"));
        attrs.insert("type".into(), "hidden".into());
        assert_eq!(implicit_role("input", &attrs), None);
        let mut sel = BTreeMap::new();
        assert_eq!(implicit_role("select", &sel), Some("combobox"));
        sel.insert("multiple".into(), String::new());
        assert_eq!(implicit_role("select", &sel), Some("listbox"));
        let mut img = BTreeMap::new();
        img.insert("alt".into(), "".into());
        assert_eq!(implicit_role("img", &img), None);
        assert_eq!(implicit_role("a", &BTreeMap::new()), None, "an anchor without href is not a link");

        let submit = with(el("e1", None, "input"), |e| { e.attrs.insert("type".into(), "submit".into()); });
        let tree = build_snapshot_tree(&[submit], SnapshotLimits::default());
        assert_eq!(tree.nodes[0].name, "Submit");
        let labelled = with(el("e1", None, "button"), |e| { e.attrs.insert("aria-label".into(), "Close dialog".into()); e.content = "×".into(); });
        assert_eq!(build_snapshot_tree(&[labelled], SnapshotLimits::default()).nodes[0].name, "Close dialog");

        let many: Vec<RawElement> = (0..50).map(|i| with(el(&format!("e{i}"), None, "button"), |e| e.content = format!("b{i}"))).collect();
        let tree = build_snapshot_tree(&many, SnapshotLimits { max_nodes: 10, ..SnapshotLimits::default() });
        assert!(tree.truncated);
        assert_eq!(tree.node_count, 10);
        let long = with(el("e1", None, "p"), |e| e.text = "word ".repeat(200));
        let tree = build_snapshot_tree(&[long], SnapshotLimits { max_name_chars: 20, ..SnapshotLimits::default() });
        assert!(tree.nodes[0].name.chars().count() <= 21);
        let tree = build_snapshot_tree(&many, SnapshotLimits { max_text_bytes: 100, ..SnapshotLimits::default() });
        assert!(tree.truncated && tree.text.len() <= 100);
    }

    #[test]
    fn key_combos_parse_to_cdp_key_events() {
        let enter = parse_key_combo("Enter").unwrap();
        assert_eq!((enter.key.as_str(), enter.key_code, enter.text.as_deref()), ("Enter", 13, Some("\r")));
        let a = parse_key_combo("Control+a").unwrap();
        assert_eq!((a.code.as_str(), a.modifiers, a.text.clone()), ("KeyA", 2, None));
        let down = parse_key_combo("shift+ArrowDown").unwrap();
        assert_eq!((down.key.as_str(), down.modifiers), ("ArrowDown", 8));
        assert_eq!(parse_key_combo("7").unwrap().code, "Digit7");
        assert_eq!(parse_key_combo("+").unwrap().key, "+");
        assert!(parse_key_combo("Hyper+x").is_err());
        assert!(parse_key_combo("NotAKey").is_err());
        assert!(parse_key_combo("").is_err());
    }
}
