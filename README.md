# SurfWolf74

Ein schlanker, datensparsamer Webbrowser für Windows. Ab Version 6 ist
SurfWolf74 in Rust geschrieben ([Tauri](https://tauri.app/)) und zeigt
Webseiten mit der WebView2-Technik von Windows an. Das Programm selbst ist
rund 7 MB groß; Sicherheitsupdates der Browser-Engine kommen automatisch über
Windows.

![SurfWolf74 Version 6](screenshot-surfwolf74.jpg)

> [!NOTE]
> **Version 6 ist ein Neuanfang.** Die bisherige Python-Version (bis 5.6,
> PyQt6/QtWebEngine) liegt weiter im Repository und bleibt die Version für
> **Linux** – siehe [Python-Version für Linux](#python-version-für-linux).

## ⬇️ Download für Windows

**[▶ SurfWolf74-Setup.exe herunterladen](https://github.com/Wolfram33/surfwolf74/releases/download/latest-dev/SurfWolf74-Setup.exe)** — installieren und starten.

Alternativ ohne Installation: **[Portable-ZIP](https://github.com/Wolfram33/surfwolf74/releases/download/latest-dev/SurfWolf74-portable.zip)** (entpacken, `surfwolf74.exe` starten).

> Der Download wird bei jeder Änderung automatisch neu gebaut (GitHub Actions).
> Alle Versionen: **[Releases](https://github.com/Wolfram33/surfwolf74/releases)**.

**Voraussetzung:** Windows 10 oder 11 mit der WebView2-Laufzeit. Unter
Windows 11 ist sie vorinstalliert, unter Windows 10 kommt sie über Windows
Update (sonst: [Download bei Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/)).

## Funktionen

- **Tabs** – per Ziehen umsortieren, duplizieren, geschlossene Tabs wiederherstellen
- **Videos inklusive H.264** – x.com / Twitter und andere Seiten spielen direkt im Browser
- **Favoriten** – Leiste und Verwaltung mit Ordnern, Suche, Sortieren und
  Verschieben per Ziehen; Import und Export im Format von Chrome, Edge und
  Firefox (HTML) sowie Import der Firefox-Sicherung (JSON)
- **Seite als Favorit ablegen** – das Schloss-Symbol der Adressleiste auf die
  Favoritenleiste oder einen Ordner ziehen
- **Website-Sperrliste** – gesperrte Websites werden nie geladen, auch nicht
  als Teil anderer Seiten
- **Normaler und strikter Schutz** – strikt bedeutet: privates Profil ohne
  bleibende Cookies, blockierte Werbe- und Tracking-Dienste, vereinheitlichte
  Gerätemerkmale (Anti-Fingerprinting)
- **Schutz vor gefälschten Adressen** (Homograph-Angriffe)
- **„Nicht verfolgen" (DNT) und Global Privacy Control** bei jedem Seitenaufruf
- JavaScript zur Laufzeit ein- und ausschalten
- Helles und dunkles Design, acht Farbwelten, Webseiten-Farben invertieren
- Anpassbare Startseite, Zoom, Vollbild, Drucken, Quelltext anzeigen,
  Entwicklerwerkzeuge
- Statusleiste mit Linkziel und aktiven Einstellungen
- Aktuelle Seite im Standardbrowser öffnen (Strg+E)

Die Tastenkürzel stehen im Browser unter **Menü → Tastaturkürzel**.

## Schutz vor gefälschten Adressen (Homograph-Angriffe)

Betrüger registrieren Adressen, die bekannten Seiten mit Zeichen fremder
Schriften nachgebaut sind, z. B. `amαzon.com` mit griechischem Alpha oder
`аррӏе.com` komplett in Kyrillisch. SurfWolf74 erkennt solche Namen und

- zeigt sie in Adress- und Statusleiste als **Punycode** (`xn--…`), also so,
  wie der Server wirklich heißt,
- blendet in der Adressleiste den Hinweis **„Gefälschte Adresse?"** mit
  Erklärung ein,
- fragt nach, bevor eine eingetippte oder eingefügte verdächtige Adresse
  geöffnet wird,
- blendet Benutzernamen vor der Adresse aus (`https://bank.de@betrug.example/`)
  und warnt davor.

Normale internationale Namen wie `müller.de`, `пример.рф` oder `日本語.jp`
bleiben lesbar. Geprüft wird: Schriftmischung in einem Namensteil, rein
kyrillische/griechische Nachbauten lateinischer Wörter und täuschende
Sonderzeichen (z. B. punktloses `ı`).

## Speicherort der Nutzerdaten

| Was | Wo |
|-----|----|
| Einstellungen, Favoriten, Sperrliste | `%APPDATA%\de.surfwolf74.browser` |
| Sicherungen der Favoriten | `%APPDATA%\de.surfwolf74.browser\sicherungen` |
| Browser-Profil (Cookies, Cache) und Protokolle | `%LOCALAPPDATA%\de.surfwolf74.browser` |

Die Daten überstehen ein Update. Der Browser räumt selbst auf: Protokolle
werden nach 30 Tagen gelöscht; von den Favoriten entsteht an jedem Tag mit
Änderungen eine Sicherung, die nach 90 Tagen gelöscht wird (die 10 neuesten
bleiben immer erhalten).

**Umstieg von Version 5:** Beim ersten Start übernimmt Version 6 die
Lesezeichen der Python-Version, wenn sie neben der EXE oder unter
`%APPDATA%\SurfWolf74` liegen. Andernfalls lassen sie sich in der
Favoritenverwaltung über **Importieren** einlesen (`bookmarks.json`).
Einstellungen und Sperrliste werden nicht übernommen.

## Aus dem Quellcode bauen (Windows)

Voraussetzungen: [Rust](https://rustup.rs/) (stabile Version) und die
Microsoft C++ Build Tools.

```powershell
cd surfwolf-tauri
cargo test
cargo build --release
```

Das Ergebnis ist `surfwolf-tauri\target\release\surfwolf74.exe`. Der Installer
entsteht mit Inno Setup aus [`windows-build/setup.iss`](windows-build/setup.iss);
den genauen Ablauf zeigt [`windows-build/README.md`](windows-build/README.md).

Aufbau des Quellcodes:

| Ordner | Inhalt |
|--------|--------|
| `surfwolf-tauri/src/` | Browserkern in Rust: Tabs, Favoriten, Sperrliste, Homograph-Schutz, WebView2-Anbindung |
| `surfwolf-tauri/ui/` | Oberfläche in HTML, CSS und JavaScript (ohne Frameworks, ohne externe Ressourcen) |

## Python-Version für Linux

Die bisherige Python-Version (5.6, [`surfwolf74.py`](surfwolf74.py)) wird
für Windows nicht mehr gebaut, läuft aber weiterhin unter Linux
(Debian/Ubuntu) und spielt dort H.264 nativ ab. Version 6 ist bisher nur
unter Windows getestet.

Start aus dem Quellcode (Python 3.10+):

```bash
pip install PyQt6 PyQt6-WebEngine
python surfwolf74.py
```

Natives Paket für Debian/Ubuntu – es nutzt Debians System-QtWebEngine und
installiert alle Abhängigkeiten automatisch:

```bash
sh linux-kiosk/debian-package/build.sh                  # erzeugt surfwolf74_<version>_all.deb
sudo apt install ./linux-kiosk/surfwolf74_<version>_all.deb
```

Danach ist „SurfWolf74" im Anwendungsmenü und über den Befehl `surfwolf74`
verfügbar. Die Nutzerdaten der Python-Version liegen im Programmordner oder,
wenn dieser nicht beschreibbar ist, unter `~/.config/surfwolf74`.

![SurfWolf74 Version 5 (Python)](screenshot-surfwolf74-darkmode.jpg)

### Linux-Kiosk-Appliance (optional)

[`linux-kiosk/`](linux-kiosk/) enthält die Bausteine, um einen PC direkt in
SurfWolf74 booten zu lassen (Vollbild, kein Desktop) – inklusive `kiosk.py`
und Autostart-Skripten. Details in [`linux-kiosk/README.md`](linux-kiosk/README.md).

## Lizenz

Dieses Projekt steht unter der [MIT-Lizenz](LICENSE).

## Autor

Rob de Roy — [Wolfram Consult GmbH & Co. KG](https://wolfram-consult.com)
