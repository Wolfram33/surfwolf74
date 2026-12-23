# Windows-Build (automatisch via GitHub Actions)

Bei jedem Push auf `master` baut GitHub automatisch die Windows-Version und
veröffentlicht sie als **öffentliches Prerelease „latest-dev"**:

- **SurfWolf74-Setup.exe** – Installer (Inno Setup)
- **SurfWolf74-portable.zip** – entpacken und `surfwolf74.exe` starten (kein Setup)
- **SHA256SUMS.txt** – Prüfsummen der beiden Dateien

👉 Download: **Releases → „Latest development build"** auf der GitHub-Seite.

## Ablauf des Workflows
Datei: [`.github/workflows/build-windows.yml`](../.github/workflows/build-windows.yml)

1. Rust auf den aktuellen stabilen Stand bringen
2. Tests ausführen (`cargo test --locked` in `surfwolf-tauri/`)
3. `surfwolf74.exe` bauen (`cargo build --release --locked`)
4. Installer mit **Inno Setup** aus [`setup.iss`](setup.iss) erzeugen
   (Version kommt aus `surfwolf-tauri/tauri.conf.json`)
5. Installer, Portable-ZIP und Prüfsummen ins Release „latest-dev" hochladen

## Manuell auslösen
GitHub → **Actions** → „Windows Build" → **Run workflow**.

## Hinweise
- Der Build dauert etwa 10 Minuten.
- „latest-dev" ist ein **Entwicklungs-Build**, kein stabiles Release.
- Die Versionsnummer steht an zwei Stellen und muss an beiden gleich sein:
  `surfwolf-tauri/Cargo.toml` und `surfwolf-tauri/tauri.conf.json`.
- Der Installer entfernt beim Update die Programmdateien der früheren
  Python-Version (bis 5.x) aus dem Installationsordner. Nutzerdaten bleiben
  erhalten.
- Lokaler Build: siehe Abschnitt „Aus dem Quellcode bauen" im
  [Haupt-README](../README.md).
- Die Python-Version (bis 5.6) wird nicht mehr automatisch gebaut. Ihr
  früherer Build-Befehl steht weiterhin in [`kombilieren.txt`](../kombilieren.txt).
