# BadUpdate Deployer

> A clean desktop utility that sorts Grimdoomer's BadUpdate exploit files onto a FAT32 USB drive in the exact layout the Xbox 360 expects — no manual file shuffling, no guesswork about which `default.xex` is the real payload.

BadUpdate Deployer scans a folder (or a pile of release zips), classifies every file against the known BadUpdate layout, shows you a plain-English deployment plan, and copies only what belongs onto the drive. The bundled Nyan Cat placeholder is caught and flagged; FreeMyXe, XeUnshackle, or a custom `.xex` is substituted automatically. Rock Band Blitz and ABadAvatar entry points are validated before you deploy, so a missing `Content/` tree or avatar stage binary is caught on the PC instead of on the console.

Built with PySide6 in the same dark, quiet theme as the rest of the toolkit. Also runs headless via `--cli` for scripting.

---

## Features

- Drag-and-drop folders and `.zip` releases; safe in-memory extraction
- Automatic classification of exploit files, payloads, `Content/` trees, Aurora, DashLaunch, `launch.ini`, `$SystemUpdate`, and XeLL binaries
- Entry-point validation for both Rock Band Blitz and ABadAvatar
- Payload picker: auto-detect (FreeMyXe → XeUnshackle), explicit choice, or custom `.xex`
- FAT32 check with a green/red drive badge — the console won't read anything else
- Deployment plan preview with `COPY` / `WARN` / `GENERATED` / `IGNORED` rows and coloured status
- Post-copy verification against the required-file manifest
- `--cli` mode with `--json` output for automation

---

## Requirements

- Python 3.11+
- PySide6 (GUI only)
- FAT32 USB drive
- Xbox 360 dashboard 17559 (the exploit is not persistent)

---

## Usage

**GUI**

```bash
python badupdate_deployer.py
```

**CLI**

```bash
python badupdate_deployer.py --cli \
  --source ~/Downloads/BadUpdate \
  --drive /media/usb \
  --entry rbb \
  --deploy
```