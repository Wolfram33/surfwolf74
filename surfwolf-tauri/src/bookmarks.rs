//! Favoriten: Baum aus Ordnern und Eintraegen, Speicherung mit Sicherungen.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::Url;

use crate::bookmarks_io::{self, ImportNode};
use crate::logging;
use crate::util::{delete_old_files, local_now, user_error, write_atomic};

const BOOKMARKS_FILE: &str = "favoriten.json";
const BACKUP_DIR: &str = "sicherungen";
const BACKUP_PREFIX: &str = "favoriten_";
const BROKEN_PREFIX: &str = "favoriten-defekt_";
const BACKUP_SUFFIX: &str = ".json";
/// Taegliche Sicherungen der Favoriten: 90 Tage, die 10 juengsten bleiben immer.
pub const BACKUP_RETENTION_DAYS: u64 = 90;
pub const BACKUP_KEEP_NEWEST: usize = 10;
/// Unlesbare Favoriten-Dateien werden aufgehoben, damit nichts verloren geht.
const BROKEN_KEEP_NEWEST: usize = 5;
const MAX_TITLE_CHARS: usize = 200;
const MAX_URL_CHARS: usize = 4_000;
pub const MAX_NODES: usize = 20_000;
const FILE_VERSION: u32 = 1;
const DEFAULT_BOOKMARKS: [(&str, &str); 3] = [
    ("DuckDuckGo", "https://duckduckgo.com/"),
    ("YouTube", "https://www.youtube.com/"),
    ("GitHub", "https://github.com/"),
];

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Node {
    Bookmark { id: String, title: String, url: String },
    Folder { id: String, title: String, children: Vec<Node> },
}

impl Node {
    pub fn id(&self) -> &str {
        match self {
            Node::Bookmark { id, .. } | Node::Folder { id, .. } => id,
        }
    }

    pub fn title(&self) -> &str {
        match self {
            Node::Bookmark { title, .. } | Node::Folder { title, .. } => title,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BookmarkFile {
    version: u32,
    next_id: u64,
    items: Vec<Node>,
}

#[derive(Default)]
pub struct BookmarkStore {
    data_dir: PathBuf,
    next_id: u64,
    pub items: Vec<Node>,
    last_backup_day: String,
}

pub fn clean_title(title: &str) -> Result<String, String> {
    let cleaned: String = title.trim().chars().filter(|ch| !ch.is_control()).collect();
    if cleaned.is_empty() {
        return Err("Bitte einen Namen eingeben.".to_string());
    }
    Ok(cleaned.chars().take(MAX_TITLE_CHARS).collect())
}

/// Speichert Adressen in Normalform. Internationale Namen liegen damit als
/// Punycode vor und koennen in der Leiste niemanden taeuschen.
pub fn clean_url(url: &str) -> Result<String, String> {
    let invalid = || "Bitte eine gültige Webadresse eingeben (http:// oder https://).".to_string();
    let trimmed = url.trim();
    if trimmed.chars().count() > MAX_URL_CHARS {
        return Err("Die Adresse ist zu lang.".to_string());
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    Url::parse(&candidate)
        .ok()
        .filter(|parsed| matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some())
        .map(|parsed| parsed.to_string())
        .ok_or_else(invalid)
}

pub fn find<'a>(items: &'a [Node], id: &str) -> Option<&'a Node> {
    items.iter().find_map(|node| match node {
        _ if node.id() == id => Some(node),
        Node::Folder { children, .. } => find(children, id),
        Node::Bookmark { .. } => None,
    })
}

fn find_mut<'a>(items: &'a mut [Node], id: &str) -> Option<&'a mut Node> {
    for node in items.iter_mut() {
        if node.id() == id {
            return Some(node);
        }
        if let Node::Folder { children, .. } = node {
            if let Some(found) = find_mut(children, id) {
                return Some(found);
            }
        }
    }
    None
}

fn take(items: &mut Vec<Node>, id: &str) -> Option<Node> {
    if let Some(position) = items.iter().position(|node| node.id() == id) {
        return Some(items.remove(position));
    }
    items.iter_mut().find_map(|node| match node {
        Node::Folder { children, .. } => take(children, id),
        Node::Bookmark { .. } => None,
    })
}

/// Ersetzt einen Ordner an Ort und Stelle durch seinen Inhalt.
fn replace_with_children(items: &mut Vec<Node>, id: &str) -> bool {
    if let Some(position) = items.iter().position(|node| node.id() == id) {
        return match items.remove(position) {
            Node::Folder { children, .. } => {
                items.splice(position..position, children);
                true
            }
            bookmark => {
                items.insert(position, bookmark);
                false
            }
        };
    }
    items.iter_mut().any(|node| match node {
        Node::Folder { children, .. } => replace_with_children(children, id),
        Node::Bookmark { .. } => false,
    })
}

pub fn count(items: &[Node]) -> usize {
    items
        .iter()
        .map(|node| match node {
            Node::Folder { children, .. } => 1 + count(children),
            Node::Bookmark { .. } => 1,
        })
        .sum()
}

impl BookmarkStore {
    fn file(&self) -> PathBuf {
        self.data_dir.join(BOOKMARKS_FILE)
    }

    fn backup_dir(&self) -> PathBuf {
        self.data_dir.join(BACKUP_DIR)
    }

    /// Laedt die Favoriten. Der zweite Wert ist ein Hinweis fuer den Nutzer,
    /// falls die Datei unlesbar war und gesichert wurde.
    pub fn load(data_dir: &Path, legacy_dirs: &[PathBuf]) -> (Self, Option<String>) {
        let mut store = Self { data_dir: data_dir.to_path_buf(), next_id: 1, ..Default::default() };
        let text = match fs::read_to_string(store.file()) {
            Ok(text) => text,
            Err(_) => {
                store.start_fresh(legacy_dirs);
                return (store, None);
            }
        };
        match serde_json::from_str::<BookmarkFile>(&text) {
            Ok(file) => {
                store.next_id = file.next_id.max(1);
                store.items = file.items;
                (store, None)
            }
            Err(error) => {
                let notice = store.keep_broken_file(&error.to_string());
                store.start_fresh(&[]);
                (store, Some(notice))
            }
        }
    }

    /// Erster Start: Favoriten der Python-Version uebernehmen, sonst Standardwerte.
    fn start_fresh(&mut self, legacy_dirs: &[PathBuf]) {
        let legacy = legacy_dirs
            .iter()
            .map(|dir| dir.join("bookmarks.json"))
            .find_map(|path| fs::read_to_string(path).ok())
            .and_then(|text| bookmarks_io::parse_import("bookmarks.json", &text).ok())
            .filter(|nodes| !nodes.is_empty());
        let nodes = legacy.unwrap_or_else(|| {
            DEFAULT_BOOKMARKS
                .iter()
                .map(|(title, url)| ImportNode::bookmark(title, url))
                .collect()
        });
        self.items = self.adopt(nodes);
        if let Err(message) = self.save() {
            logging::warn("Favoriten konnten beim ersten Start nicht angelegt werden.", json!({ "meldung": message }));
        }
    }

    fn keep_broken_file(&self, cause: &str) -> String {
        let target = self.backup_dir().join(format!(
            "{BROKEN_PREFIX}{}{BACKUP_SUFFIX}",
            local_now().file_stamp()
        ));
        let copied = fs::create_dir_all(self.backup_dir()).and_then(|_| fs::copy(self.file(), &target));
        logging::error("Favoriten-Datei unlesbar", json!({ "ursache": cause, "gesichert": copied.is_ok() }));
        delete_old_files(&self.backup_dir(), BROKEN_PREFIX, BACKUP_SUFFIX, 0, BROKEN_KEEP_NEWEST);
        if copied.is_ok() {
            format!(
                "Die Favoriten-Datei war nicht lesbar und wurde gesichert als:\n{}\n\nDer Browser startet mit den Standard-Favoriten. Die gesicherte Datei lässt sich in der Favoritenverwaltung wieder importieren, sobald sie repariert ist.",
                target.display()
            )
        } else {
            "Die Favoriten-Datei war nicht lesbar und konnte nicht gesichert werden. Der Browser startet mit den Standard-Favoriten.".to_string()
        }
    }

    fn new_id(&mut self) -> String {
        let id = self.next_id;
        self.next_id += 1;
        id.to_string()
    }

    /// Vergibt IDs fuer importierte Eintraege und prueft Namen und Adressen.
    fn adopt(&mut self, nodes: Vec<ImportNode>) -> Vec<Node> {
        nodes
            .into_iter()
            .filter_map(|node| {
                let title = clean_title(&node.title).unwrap_or_else(|_| "Ohne Namen".to_string());
                match node.url {
                    Some(url) => clean_url(&url)
                        .ok()
                        .map(|url| Node::Bookmark { id: self.new_id(), title, url }),
                    None => {
                        let id = self.new_id();
                        Some(Node::Folder { id, title, children: self.adopt(node.children) })
                    }
                }
            })
            .collect()
    }

    /// Kinderliste eines Ordners; `None` steht fuer die oberste Ebene (Favoritenleiste).
    fn children_mut(&mut self, parent_id: Option<&str>) -> Result<&mut Vec<Node>, String> {
        let Some(id) = parent_id else {
            return Ok(&mut self.items);
        };
        match find_mut(&mut self.items, id) {
            Some(Node::Folder { children, .. }) => Ok(children),
            _ => Err("Der Zielordner existiert nicht mehr.".to_string()),
        }
    }

    fn insert(&mut self, parent_id: Option<&str>, node: Node, index: Option<usize>) -> Result<(), String> {
        if count(&self.items) >= MAX_NODES {
            return Err("Die Favoritenliste ist voll. Bitte zuerst Einträge löschen.".to_string());
        }
        let children = self.children_mut(parent_id)?;
        let position = index.unwrap_or(children.len()).min(children.len());
        children.insert(position, node);
        Ok(())
    }

    pub fn add_bookmark(&mut self, parent_id: Option<&str>, title: &str, url: &str, index: Option<usize>) -> Result<(), String> {
        let node = Node::Bookmark { id: self.new_id(), title: clean_title(title)?, url: clean_url(url)? };
        self.insert(parent_id, node, index)?;
        self.save()
    }

    pub fn add_folder(&mut self, parent_id: Option<&str>, title: &str) -> Result<(), String> {
        let node = Node::Folder { id: self.new_id(), title: clean_title(title)?, children: Vec::new() };
        self.insert(parent_id, node, None)?;
        self.save()
    }

    pub fn update(&mut self, id: &str, new_title: &str, new_url: Option<&str>) -> Result<(), String> {
        let cleaned_title = clean_title(new_title)?;
        match find_mut(&mut self.items, id) {
            Some(Node::Bookmark { title, url, .. }) => {
                if let Some(text) = new_url {
                    *url = clean_url(text)?;
                }
                *title = cleaned_title;
            }
            Some(Node::Folder { title, .. }) => *title = cleaned_title,
            None => return Err("Dieser Favorit existiert nicht mehr.".to_string()),
        }
        self.save()
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        take(&mut self.items, id).ok_or_else(|| "Dieser Favorit existiert nicht mehr.".to_string())?;
        self.save()
    }

    pub fn move_node(&mut self, id: &str, parent_id: Option<&str>, index: usize) -> Result<(), String> {
        let moving = find(&self.items, id).ok_or_else(|| "Dieser Favorit existiert nicht mehr.".to_string())?;
        let into_itself = parent_id.is_some_and(|parent| {
            parent == id || matches!(moving, Node::Folder { children, .. } if find(children, parent).is_some())
        });
        if into_itself {
            return Err("Ein Ordner kann nicht in sich selbst verschoben werden.".to_string());
        }
        self.children_mut(parent_id)?;
        let node = take(&mut self.items, id).ok_or_else(|| "Dieser Favorit existiert nicht mehr.".to_string())?;
        self.insert(parent_id, node, Some(index))?;
        self.save()
    }

    /// Loest einen Ordner auf: Sein Inhalt rueckt an seine Stelle, eine Ebene hoeher.
    pub fn unpack(&mut self, id: &str) -> Result<(), String> {
        if !replace_with_children(&mut self.items, id) {
            return Err("Dieser Ordner existiert nicht mehr.".to_string());
        }
        self.save()
    }

    /// Sortiert einen Ordner nach Namen: Ordner zuerst, dann Eintraege.
    pub fn sort(&mut self, parent_id: Option<&str>) -> Result<(), String> {
        self.children_mut(parent_id)?.sort_by_key(|node| {
            (matches!(node, Node::Bookmark { .. }), node.title().to_lowercase())
        });
        self.save()
    }

    /// Legt importierte Eintraege in einem neuen Ordner ab; liefert deren Anzahl.
    pub fn import(&mut self, nodes: Vec<ImportNode>) -> Result<usize, String> {
        let children = self.adopt(nodes);
        let imported = count(&children);
        if imported == 0 {
            return Err("In der Datei wurden keine Favoriten gefunden.".to_string());
        }
        if count(&self.items) + imported >= MAX_NODES {
            return Err("Der Import ist zu groß für die Favoritenliste.".to_string());
        }
        let title = format!("Importiert {}", local_now().date());
        let folder = Node::Folder { id: self.new_id(), title, children };
        self.items.push(folder);
        logging::info("Favoriten importiert", json!({ "anzahl": imported }));
        self.save().map(|_| imported)
    }

    pub fn save(&mut self) -> Result<(), String> {
        let failed = "Die Favoriten konnten nicht gespeichert werden. Bitte Schreibrechte und freien Speicherplatz prüfen.";
        let file = BookmarkFile { version: FILE_VERSION, next_id: self.next_id, items: self.items.clone() };
        let text = serde_json::to_string_pretty(&file).map_err(|error| user_error(failed, error))?;
        self.backup_once_per_day();
        write_atomic(&self.file(), text.as_bytes()).map_err(|error| user_error(failed, error))
    }

    /// Sichert den Stand vor der ersten Aenderung des Tages und raeumt alte Sicherungen auf.
    fn backup_once_per_day(&mut self) {
        let now = local_now();
        if self.last_backup_day == now.date() || !self.file().exists() {
            return;
        }
        self.last_backup_day = now.date();
        let dir = self.backup_dir();
        let target = dir.join(format!("{BACKUP_PREFIX}{}{BACKUP_SUFFIX}", now.file_stamp()));
        if let Err(error) = fs::create_dir_all(&dir).and_then(|_| fs::copy(self.file(), &target)) {
            logging::warn("Favoriten-Sicherung fehlgeschlagen", json!({ "ursache": error.to_string() }));
        }
        delete_old_files(&dir, BACKUP_PREFIX, BACKUP_SUFFIX, BACKUP_RETENTION_DAYS, BACKUP_KEEP_NEWEST);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_tree() -> BookmarkStore {
        let dir = std::env::temp_dir().join(format!("surfwolf-test-{}", std::process::id()));
        let mut store = BookmarkStore { data_dir: dir, next_id: 1, ..Default::default() };
        store.add_folder(None, "Ordner").unwrap();
        store.add_bookmark(Some("1"), "B", "b.example", None).unwrap();
        store.add_bookmark(Some("1"), "a", "https://a.example/x", None).unwrap();
        store.add_folder(Some("1"), "Unter").unwrap();
        store
    }

    #[test]
    fn baum_operationen() {
        let mut store = store_with_tree();
        assert_eq!(count(&store.items), 4);
        assert!(store.move_node("1", Some("4"), 0).is_err(), "Ordner in eigenen Unterordner");
        store.move_node("3", None, 0).unwrap();
        assert_eq!(store.items[0].title(), "a");
        store.sort(None).unwrap();
        assert_eq!(store.items[0].title(), "Ordner");
        store.update("2", "Neu", Some("neu.example")).unwrap();
        assert!(matches!(find(&store.items, "2"), Some(Node::Bookmark { url, .. }) if url == "https://neu.example/"));
        assert!(store.unpack("2").is_err(), "nur Ordner lassen sich auflösen");
        store.unpack("1").unwrap();
        let titles: Vec<&str> = store.items.iter().map(Node::title).collect();
        assert_eq!(titles, ["Neu", "Unter", "a"], "Inhalt steht an der Stelle des Ordners");
        store.delete("4").unwrap();
        store.delete("2").unwrap();
        assert_eq!(count(&store.items), 1);
        assert!(store.add_bookmark(None, " ", "x.example", None).is_err());
        assert!(store.add_bookmark(None, "x", "javascript:alert(1)", None).is_err());
        let _ = fs::remove_dir_all(&store.data_dir);
    }
}
