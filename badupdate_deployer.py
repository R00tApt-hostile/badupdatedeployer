#!/usr/bin/env python3
"""
badupdate_deployer.py — sorts BadUpdate (Xbox 360 hypervisor exploit) files
onto a FAT32 USB drive in the layout the exploit expects.

Layout (root of USB):
    BadUpdatePayload/    exploit stages + payload (default.xex)
    Content/             Rock Band Blitz save/update + XeXMenu content
    name.txt             drive label hint (generated if missing)

Optional extras:
    Aurora/, launch.ini, Applications/DashLaunch/, Games/, Emulators/,
    $SystemUpdate/, JRPC2.xex

GUI:  python badupdate_deployer.py
CLI:  python badupdate_deployer.py --cli --source <dir-or-zip> --drive <path> --deploy

Requires: PySide6 (GUI only). Everything else is stdlib.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

# ---------------------------------------------------------------------------
# Optional PySide6 import — allows --cli to work without Qt installed
# ---------------------------------------------------------------------------

try:
    from PySide6.QtCore import Qt, QThread, QTimer, Signal
    from PySide6.QtGui import QColor, QFont
    from PySide6.QtWidgets import (
        QApplication, QButtonGroup, QCheckBox, QComboBox, QFileDialog,
        QFrame, QHBoxLayout, QLabel, QListWidget, QMainWindow, QMessageBox,
        QProgressBar, QPushButton, QRadioButton, QScrollArea, QSizePolicy,
        QTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
    )
    _QT_AVAILABLE = True
except Exception:
    _QT_AVAILABLE = False


# ---------------------------------------------------------------------------
# Constants — the BadUpdate layout
# ---------------------------------------------------------------------------

APP_TITLE = "BadUpdate Deployer"
APP_VERSION = "1.0"

ROOT_DIRS = ("BadUpdatePayload", "Content")

# Files that must end up in BadUpdatePayload/ regardless of where they were
# found in the source tree.
PAYLOAD_DIR = "BadUpdatePayload"
CONTENT_DIR = "Content"

# Exact file names that belong in BadUpdatePayload/ (case-insensitive).
EXPLOIT_FILES = {
    "badstorage.xex.dll",
    "badupdateexploit-2ndstage.bin",
    "badupdateexploit-3rdstage.bin",
    "badupdateexploit-4thstage.bin",
    "badupdateexploit-avatar-2ndstage.bin",
    "badupdateexploit-avatar-3rdstage.bin",
    "badupdateexploit-avatar-data.bin",
    "gamerprofile.xex",
    "update_data.bin",
    "xke_update.bin",
}

# Required for every entry point.
COMMON_REQUIRED_FILES = (
    "BadUpdatePayload/default.xex",
    "BadUpdatePayload/BadUpdateExploit-4thStage.bin",
    "BadUpdatePayload/BadStorage.xex.dll",
)

# Rock Band Blitz entry point needs the two content trees.
RBB_REQUIRED_PREFIXES = (
    "Content/0000000000000000/C0DE9999/00080000/C0DE99990F586558",
    "Content/E0002FF78DFBDE7B/FFFE07D1/00010000/E0002FF78DFBDE7B",
)

# ABadAvatar entry point needs the avatar stage binaries.
AVATAR_REQUIRED_FILES = (
    "BadUpdatePayload/BadUpdateExploit-Avatar-2ndStage.bin",
    "BadUpdatePayload/BadUpdateExploit-Avatar-3rdStage.bin",
    "BadUpdatePayload/BadUpdateExploit-Avatar-Data.bin",
)

ENTRY_RBB = "rbb"
ENTRY_AVATAR = "abadavatar"

PAYLOAD_AUTO = "auto"
PAYLOAD_FREEMYXE = "freemyxe"
PAYLOAD_XEUNSHACKLE = "xeunshackle"
PAYLOAD_CUSTOM = "custom"

JUNK_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Classified:
    source: Path
    dest: str              # relative POSIX path on the USB root
    category: str          # payload / placeholder / exploit / content / ...
    note: str = ""
    size: int = 0


@dataclass
class PlanItem:
    action: str            # copy / skip / generate / warn
    dest: str
    source: Optional[Path] = None
    category: str = ""
    note: str = ""
    size: int = 0


@dataclass
class DeployPlan:
    items: list[PlanItem] = field(default_factory=list)
    ignored: list[tuple[Path, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    missing_required: list[str] = field(default_factory=list)
    payload_source: Optional[Path] = None
    total_bytes: int = 0

    @property
    def copy_items(self) -> list[PlanItem]:
        return [i for i in self.items if i.action in ("copy", "generate")]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _lower_parts(rel: Path) -> tuple[str, ...]:
    return tuple(p.lower() for p in rel.parts)


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> Path:
    """Extract a zip while preventing path traversal."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            name = member.filename.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                continue
            target = dest_dir / name
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    return dest_dir


def _maybe_descend(root: Path) -> Path:
    """
    If the user selected an extracted release that has one top-level folder
    containing BadUpdatePayload, descend into it.
    """
    if (root / PAYLOAD_DIR).is_dir():
        return root
    children = [p for p in root.iterdir() if p.is_dir()]
    candidates = [p for p in children if (p / PAYLOAD_DIR).is_dir()]
    if len(candidates) == 1:
        return candidates[0]
    return root


def expand_sources(
    sources: Iterable[Path],
    temp_root: Path,
    cache: Optional[dict[Path, Path]] = None,
) -> list[Path]:
    """Turn a mix of folders and zips into a list of scan roots."""
    cache = cache if cache is not None else {}
    roots: list[Path] = []
    for i, src in enumerate(sources):
        src = Path(src)
        if not src.exists():
            continue
        if src.suffix.lower() == ".zip":
            if src not in cache:
                extract_dir = temp_root / f"zip_{i}_{src.stem}"
                cache[src] = _safe_extract_zip(src, extract_dir)
            root = _maybe_descend(cache[src])
        elif src.is_dir():
            root = _maybe_descend(src)
        else:
            continue
        if root not in roots:
            roots.append(root)
    return roots


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify(rel: Path, source: Path) -> Classified:
    """Map one file from the source tree to a USB-relative destination."""
    lower = _lower_parts(rel)
    name = lower[-1]
    size = 0
    try:
        size = source.stat().st_size
    except OSError:
        pass

    # Junk
    if name in JUNK_NAMES or name.startswith("._") or "__macosx" in lower:
        return Classified(source, "", "junk", "system file", size)

    # name.txt lives at the root
    if name == "name.txt":
        return Classified(source, "name.txt", "root", "drive label hint", size)

    # BadUpdatePayload tree
    if PAYLOAD_DIR.lower() in lower:
        idx = lower.index(PAYLOAD_DIR.lower())
        rest = Path(*rel.parts[idx + 1:])
        rest_lower = tuple(p.lower() for p in rest.parts)

        if len(rest_lower) >= 2 and rest_lower[0] == "dashboard" and rest_lower[-1] == "default.xex":
            return Classified(
                source,
                f"{PAYLOAD_DIR}/Dashboard/default.xex",
                "payload_dashboard",
                "FreeMyXe dashboard launcher",
                size,
            )
        if rest_lower == ("default.xex",):
            return Classified(
                source,
                f"{PAYLOAD_DIR}/default.xex",
                "placeholder",
                "bundled Nyan Cat placeholder — replace with FreeMyXe/XeUnshackle",
                size,
            )
        return Classified(source, f"{PAYLOAD_DIR}/{rest.as_posix()}", "exploit", "", size)

    # Content tree (Rock Band Blitz save/update, XeXMenu content)
    if "content" in lower:
        idx = lower.index("content")
        rest = Path(*rel.parts[idx + 1:])
        return Classified(source, f"{CONTENT_DIR}/{rest.as_posix()}", "content", "", size)

    # Optional trees
    for folder, category in (
        ("aurora", "aurora"),
        ("applications", "applications"),
        ("games", "games"),
        ("emulators", "emulators"),
    ):
        if folder in lower:
            idx = lower.index(folder)
            rest = Path(*rel.parts[idx + 1:])
            note = ""
            if folder == "applications" and "dashlaunch" in tuple(p.lower() for p in rest.parts):
                category = "dashlaunch"
                note = "DashLaunch application"
            return Classified(source, f"{folder.capitalize()}/{rest.as_posix()}", category, note, size)

    if "$systemupdate" in lower:
        idx = lower.index("$systemupdate")
        rest = Path(*rel.parts[idx + 1:])
        return Classified(source, f"$SystemUpdate/{rest.as_posix()}", "systemupdate", "", size)

    if name == "launch.ini":
        return Classified(source, "launch.ini", "launchini", "DashLaunch config", size)

    if name == "jrpc2.xex":
        return Classified(source, "JRPC2.xex", "root", "optional JRPC2 plugin", size)

    # Payload candidates (renamed to default.xex by the plan builder)
    if name == "freemyxe.xex":
        return Classified(source, f"{PAYLOAD_DIR}/default.xex", "payload", "FreeMyXe payload", size)
    if name.startswith("xeunshackle") and name.endswith(".xex"):
        return Classified(source, f"{PAYLOAD_DIR}/default.xex", "payload", "XeUnshackle payload", size)
    if name == "default.xex":
        return Classified(source, f"{PAYLOAD_DIR}/default.xex", "payload", "XEX payload", size)

    # XeLL binaries
    if re.match(r"^xell.*\.bin$", name):
        return Classified(source, f"{PAYLOAD_DIR}/{name}", "exploit", "XeLL payload", size)

    # Known BadUpdate exploit files sitting outside BadUpdatePayload/
    if name in EXPLOIT_FILES:
        return Classified(source, f"{PAYLOAD_DIR}/{name}", "exploit", "", size)

    return Classified(source, "", "unknown", "unrecognised file", size)


# ---------------------------------------------------------------------------
# Plan building
# ---------------------------------------------------------------------------

def _extra_enabled(category: str, extras: dict[str, bool]) -> bool:
    mapping = {
        "aurora": "aurora",
        "launchini": "launchini",
        "dashlaunch": "dashlaunch",
        "applications": "applications",
        "games": "games",
        "emulators": "emulators",
        "systemupdate": "systemupdate",
    }
    key = mapping.get(category)
    return key is None or bool(extras.get(key, True))


def _pick_payload(
    classified: list[Classified],
    mode: str,
    custom: Optional[Path],
) -> tuple[Optional[Classified], list[str]]:
    warnings: list[str] = []
    candidates = [c for c in classified if c.category == "payload"]

    if mode == PAYLOAD_CUSTOM:
        if custom and custom.is_file():
            return Classified(custom, f"{PAYLOAD_DIR}/default.xex", "payload", "custom payload", custom.stat().st_size), warnings
        warnings.append("Custom payload selected but no valid .xex was chosen.")
        return None, warnings

    if mode == PAYLOAD_FREEMYXE:
        chosen = next((c for c in candidates if c.source.name.lower() == "freemyxe.xex"), None)
        if chosen:
            return chosen, warnings
        warnings.append("FreeMyXe.xex not found in the selected sources; falling back to auto-detect.")

    if mode == PAYLOAD_XEUNSHACKLE:
        chosen = next((c for c in candidates if "xeunshackle" in c.source.name.lower()), None)
        if chosen:
            return chosen, warnings
        warnings.append("XeUnshackle .xex not found in the selected sources; falling back to auto-detect.")

    # Auto: FreeMyXe first, then XeUnshackle, then any other XEX payload.
    for pred in (
        lambda c: c.source.name.lower() == "freemyxe.xex",
        lambda c: "xeunshackle" in c.source.name.lower(),
        lambda c: True,
    ):
        chosen = next((c for c in candidates if pred(c)), None)
        if chosen:
            return chosen, warnings

    return None, warnings


def validate_plan(plan: DeployPlan, entry_point: str) -> list[str]:
    missing: list[str] = []
    dests = {item.dest for item in plan.copy_items}

    for f in COMMON_REQUIRED_FILES:
        if f not in dests:
            missing.append(f)

    if entry_point == ENTRY_AVATAR:
        for f in AVATAR_REQUIRED_FILES:
            if f not in dests:
                missing.append(f)
    else:
        for prefix in RBB_REQUIRED_PREFIXES:
            if not any(d.startswith(prefix + "/") for d in dests):
                missing.append(prefix + "/")
    return missing


def build_plan(
    sources: Iterable[Path],
    entry_point: str,
    payload_mode: str,
    custom_payload: Optional[Path],
    extras: dict[str, bool],
    temp_root: Path,
    zip_cache: Optional[dict[Path, Path]] = None,
) -> DeployPlan:
    plan = DeployPlan()
    roots = expand_sources(sources, temp_root, zip_cache)
    if not roots:
        plan.warnings.append("No source folders or zips selected.")
        return plan

    classified: list[Classified] = []
    for root in roots:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                classified.append(classify(path.relative_to(root), path))

    chosen_payload, payload_warnings = _pick_payload(classified, payload_mode, custom_payload)
    plan.warnings.extend(payload_warnings)
    plan.payload_source = chosen_payload.source if chosen_payload else None

    items: dict[str, PlanItem] = {}

    for c in classified:
        if c.category in ("junk", "unknown"):
            plan.ignored.append((c.source, c.note or "unrecognised"))
            continue
        if not _extra_enabled(c.category, extras):
            continue
        if c.category == "payload":
            continue  # handled below
        if c.category == "placeholder":
            if chosen_payload is not None:
                continue  # replaced by the real payload
            items[c.dest] = PlanItem(
                "warn", c.dest, c.source, c.category,
                "bundled default.xex is a Nyan Cat video — choose FreeMyXe/XeUnshackle/custom",
                c.size,
            )
            continue

        item = PlanItem("copy", c.dest, c.source, c.category, c.note, c.size)
        existing = items.get(c.dest)
        if existing is None or existing.category == "placeholder":
            items[c.dest] = item
        else:
            plan.ignored.append((c.source, f"duplicate of {c.dest}"))

    if chosen_payload is not None:
        items[f"{PAYLOAD_DIR}/default.xex"] = PlanItem(
            "copy",
            f"{PAYLOAD_DIR}/default.xex",
            chosen_payload.source,
            "payload",
            chosen_payload.note,
            chosen_payload.size,
        )
    else:
        plan.warnings.append(
            "No replacement payload found. Copy FreeMyXe.xex, XeUnshackle.xex or a "
            "retail-format default.xex into the source and rescan."
        )

    if "name.txt" not in items:
        items["name.txt"] = PlanItem(
            "generate", "name.txt", None, "root", "generated by deployer", len(b"BadUpdate\n")
        )

    plan.items = sorted(items.values(), key=lambda i: i.dest.lower())
    plan.total_bytes = sum(i.size for i in plan.items if i.action in ("copy", "generate"))
    plan.missing_required = validate_plan(plan, entry_point)
    return plan


# ---------------------------------------------------------------------------
# Drive detection / FAT32 check (same approach as OPL Studio)
# ---------------------------------------------------------------------------

def detect_drives() -> list[dict]:
    drives: list[dict] = []
    seen: set[str] = set()

    if sys.platform.startswith("win"):
        import string
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        for letter in string.ascii_uppercase:
            root = f"{letter}:\\"
            if not os.path.exists(root):
                continue
            dtype = kernel32.GetDriveTypeW(root)
            if dtype not in (2, 3):  # removable or fixed
                continue
            try:
                usage = shutil.disk_usage(root)
            except OSError:
                continue
            if usage.total == 0:
                continue
            drives.append({
                "path": root,
                "label": f"{letter}:",
                "total": usage.total,
                "free": usage.free,
                "removable": dtype == 2,
            })
            seen.add(root)
    else:
        bases = ["/media", "/mnt", "/run/media", "/Volumes"]
        candidates: list[str] = []
        for base in bases:
            if not os.path.isdir(base):
                continue
            try:
                for entry in os.listdir(base):
                    path = os.path.join(base, entry)
                    if not os.path.isdir(path):
                        continue
                    if os.path.ismount(path):
                        candidates.append(path)
                    else:
                        try:
                            for sub in os.listdir(path):
                                subpath = os.path.join(path, sub)
                                if os.path.ismount(subpath):
                                    candidates.append(subpath)
                        except OSError:
                            pass
            except OSError:
                pass
        for path in candidates:
            if path in seen:
                continue
            try:
                usage = shutil.disk_usage(path)
            except OSError:
                continue
            if usage.total == 0:
                continue
            drives.append({
                "path": path,
                "label": os.path.basename(path) or path,
                "total": usage.total,
                "free": usage.free,
                "removable": True,
            })
            seen.add(path)

    drives.sort(key=lambda d: (not d["removable"], d["label"].lower()))
    return drives


def _is_fat32_windows(path: Path) -> bool:
    drive = os.path.splitdrive(str(path.resolve()))[0]
    if not drive:
        return False
    root = drive + "\\"
    fs_name = ctypes.create_unicode_buffer(261)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(  # type: ignore[attr-defined]
        ctypes.c_wchar_p(root), None, 0, None, None, None, fs_name, len(fs_name)
    )
    return bool(ok) and fs_name.value.upper() == "FAT32"


def _is_fat32_unix(path: Path) -> bool:
    import subprocess
    try:
        out = subprocess.check_output(["df", "-T", str(path)], stderr=subprocess.DEVNULL, text=True)
    except Exception:
        return False
    lines = [ln for ln in out.splitlines() if ln.strip()]
    if len(lines) < 2:
        return False
    header = lines[0].lower()
    data = lines[1].split()
    if "type" in header:
        try:
            idx = header.split().index("type")
        except ValueError:
            idx = 1
        if idx < len(data):
            return data[idx].lower() in ("fat32", "vfat", "msdos")
    return any(tok.lower() in ("fat32", "vfat") for tok in data)


def is_fat32(path: Path) -> bool:
    p = Path(path)
    if not p.exists():
        p = p.parent
        while not p.exists() and p != p.parent:
            p = p.parent
    try:
        if sys.platform.startswith("win"):
            return _is_fat32_windows(p)
        return _is_fat32_unix(p)
    except Exception:
        return False


def format_size(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


# ---------------------------------------------------------------------------
# Deployment worker
# ---------------------------------------------------------------------------

if _QT_AVAILABLE:
    class DeployWorker(QThread):
        progress = Signal(str, int, int)      # message, done_bytes, total_bytes
        log = Signal(str)
        finished_ok = Signal(bool, str)

        def __init__(self, plan: DeployPlan, target: Path, overwrite: bool, parent=None):
            super().__init__(parent)
            self.plan = plan
            self.target = target
            self.overwrite = overwrite
            self._cancel = False

        def cancel(self) -> None:
            self._cancel = True

        def run(self) -> None:
            total = self.plan.total_bytes or 1
            done = 0
            copied = 0
            skipped = 0
            failed = 0

            try:
                self.target.mkdir(parents=True, exist_ok=True)
                for item in self.plan.items:
                    if self._cancel:
                        self.finished_ok.emit(False, "Cancelled.")
                        return
                    if item.action not in ("copy", "generate"):
                        continue

                    dest = self.target / item.dest
                    dest.parent.mkdir(parents=True, exist_ok=True)

                    if item.action == "generate":
                        try:
                            dest.write_bytes(b"BadUpdate\n")
                            done += item.size
                            copied += 1
                            self.log.emit(f"✓ generated {item.dest}")
                            self.progress.emit(f"Generated {item.dest}", done, total)
                        except Exception as exc:
                            failed += 1
                            self.log.emit(f"✗ {item.dest}: {exc}")
                        continue

                    assert item.source is not None
                    if dest.exists() and not self.overwrite:
                        skipped += 1
                        done += item.size
                        self.log.emit(f"↷ skipped existing {item.dest}")
                        self.progress.emit(f"Skipped {item.dest}", done, total)
                        continue

                    try:
                        self._copy_file(item.source, dest, item.dest, done, total)
                        done += item.size
                        copied += 1
                    except Exception as exc:
                        failed += 1
                        self.log.emit(f"✗ {item.dest}: {exc}")

                missing = verify_drive(self.target, ENTRY_RBB)  # entry point checked by caller
                msg = f"Copied {copied} file(s)"
                if skipped:
                    msg += f", skipped {skipped}"
                if failed:
                    msg += f", failed {failed}"
                self.finished_ok.emit(failed == 0, msg)
            except Exception as exc:
                self.finished_ok.emit(False, f"Deployment error: {exc}")

        def _copy_file(self, src: Path, dest: Path, dest_rel: str, done: int, total: int) -> None:
            tmp = dest.with_name(dest.name + ".part")
            copied = 0
            last_emit = 0.0
            with src.open("rb") as fsrc, tmp.open("wb") as fdst:
                while True:
                    if self._cancel:
                        raise RuntimeError("cancelled")
                    buf = fsrc.read(1024 * 1024)
                    if not buf:
                        break
                    fdst.write(buf)
                    copied += len(buf)
                    now = time.monotonic()
                    if now - last_emit >= 0.08:
                        self.progress.emit(
                            f"Copying {dest_rel} — {copied // 1024 // 1024} MB",
                            done + copied,
                            total,
                        )
                        last_emit = now
            os.replace(tmp, dest)
            self.log.emit(f"✓ {dest_rel}")
            self.progress.emit(f"Copied {dest_rel}", done + copied, total)


def verify_drive(root: Path, entry_point: str) -> list[str]:
    missing: list[str] = []
    for f in COMMON_REQUIRED_FILES:
        if not (root / f).is_file():
            missing.append(f)
    if entry_point == ENTRY_AVATAR:
        for f in AVATAR_REQUIRED_FILES:
            if not (root / f).is_file():
                missing.append(f)
    else:
        for prefix in RBB_REQUIRED_PREFIXES:
            p = root / prefix
            if not p.is_dir() or not any(p.rglob("*")):
                missing.append(prefix + "/")
    if not (root / "name.txt").is_file():
        missing.append("name.txt")
    return missing


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

if _QT_AVAILABLE:
    QSS = """
    * { color: #E5E7EB; font-family: "Inter", "Segoe UI", sans-serif; font-size: 13px; }
    QMainWindow, QWidget#Central { background-color: #0F1117; }
    QLabel#Title { color: #FFFFFF; font-size: 24px; font-weight: 700; letter-spacing: -0.4px; }
    QLabel#Subtitle { color: #8B92A5; font-size: 12px; }
    QLabel#SectionTitle { color: #E5E7EB; font-size: 13px; font-weight: 600; }
    QLabel#Muted { color: #8B92A5; font-size: 11px; }
    QFrame#Card { background-color: #181B24; border: 1px solid #232838; border-radius: 12px; }
    QPushButton#Primary {
        background-color: #3B82F6; color: white; border: none; border-radius: 10px;
        padding: 14px 22px; font-size: 14px; font-weight: 600;
    }
    QPushButton#Primary:hover { background-color: #2563EB; }
    QPushButton#Primary:disabled { background-color: #232838; color: #5A6275; }
    QPushButton#Secondary {
        background-color: #232838; color: #E5E7EB; border: 1px solid #2A2F3E;
        border-radius: 9px; padding: 8px 14px; font-size: 12px; font-weight: 500;
    }
    QPushButton#Secondary:hover { background-color: #2A2F3E; border-color: #3B82F6; }
    QPushButton#Ghost {
        background: transparent; color: #8B92A5; border: none; border-radius: 7px;
        padding: 6px 10px; font-size: 12px;
    }
    QPushButton#Ghost:hover { background-color: #1E2230; color: #E5E7EB; }
    QComboBox, QLineEdit {
        background-color: #141720; border: 1px solid #232838; border-radius: 9px;
        padding: 8px 12px; color: #E5E7EB; min-height: 18px;
    }
    QComboBox:hover, QComboBox:focus, QLineEdit:focus { border-color: #3B82F6; }
    QComboBox::drop-down { border: none; width: 26px; }
    QComboBox QAbstractItemView {
        background-color: #181B24; border: 1px solid #2A2F3E;
        selection-background-color: #1E2A44; selection-color: #60A5FA;
    }
    QProgressBar {
        background-color: #1A1E28; border: none; border-radius: 5px; height: 6px;
        color: transparent; text-align: center;
    }
    QProgressBar::chunk { background-color: #3B82F6; border-radius: 5px; }
    QScrollArea { background: transparent; border: none; }
    QScrollBar:vertical { background: transparent; width: 10px; }
    QScrollBar::handle:vertical { background: #2A2F3E; border-radius: 5px; min-height: 30px; }
    QScrollBar::handle:vertical:hover { background: #3B82F6; }
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
    QListWidget, QTreeWidget {
        background-color: #141720; border: 1px solid #232838; border-radius: 9px;
        padding: 6px; outline: none;
    }
    QTreeWidget::item { padding: 4px; }
    QTreeWidget::item:selected { background-color: #1E2A44; color: #60A5FA; }
    QHeaderView::section {
        background-color: #141720; color: #8B92A5; border: none;
        padding: 6px; font-size: 11px; font-weight: 600;
    }
    QTextEdit {
        background-color: #141720; border: 1px solid #232838; border-radius: 9px;
        padding: 8px; color: #8B92A5; font-family: "JetBrains Mono", monospace; font-size: 11px;
    }
    QCheckBox { color: #E5E7EB; font-size: 12px; padding: 4px; spacing: 8px; }
    QCheckBox::indicator {
        width: 16px; height: 16px; border-radius: 4px;
        border: 1px solid #2A2F3E; background-color: #141720;
    }
    QCheckBox::indicator:checked { background-color: #3B82F6; border-color: #3B82F6; }
    QRadioButton { color: #E5E7EB; font-size: 12px; padding: 4px; spacing: 8px; }
    QRadioButton::indicator {
        width: 15px; height: 15px; border-radius: 8px;
        border: 1px solid #2A2F3E; background-color: #141720;
    }
    QRadioButton::indicator:checked { background-color: #3B82F6; border-color: #3B82F6; }
    """

    class DropZone(QFrame):
        dropped = Signal(list)

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setAcceptDrops(True)
            self.setMinimumHeight(88)
            self.setStyleSheet(
                "QFrame { background-color:#141720; border:2px dashed #2A2F3E; border-radius:12px; }"
                "QFrame[drag='true'] { border-color:#3B82F6; background-color:#1A2338; }"
            )
            lay = QVBoxLayout(self)
            lay.setContentsMargins(16, 14, 16, 14)
            t = QLabel("Drop BadUpdate folders or .zip files here")
            t.setAlignment(Qt.AlignCenter)
            t.setStyleSheet("font-size:13px; font-weight:600; border:none;")
            lay.addWidget(t)
            s = QLabel("Grimdoomer release zip · FreeMyXe · XeUnshackle · ABadAvatar · Aurora")
            s.setAlignment(Qt.AlignCenter)
            s.setStyleSheet("font-size:10px; color:#8B92A5; border:none;")
            lay.addWidget(s)

        def dragEnterEvent(self, event):
            if event.mimeData().hasUrls():
                event.acceptProposedAction()
                self.setProperty("drag", "true")
                self.style().polish(self)

        def dragLeaveEvent(self, event):
            self.setProperty("drag", "false")
            self.style().polish(self)

        def dropEvent(self, event):
            self.setProperty("drag", "false")
            self.style().polish(self)
            paths = []
            for url in event.mimeData().urls():
                p = url.toLocalFile()
                if p:
                    paths.append(p)
            if paths:
                self.dropped.emit(paths)

    def _card() -> QFrame:
        f = QFrame()
        f.setObjectName("Card")
        return f

    def _section_label(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setObjectName("SectionTitle")
        return lbl

    class BadUpdateDeployer(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle(APP_TITLE)
            self.setMinimumSize(1080, 780)
            self.resize(1280, 900)

            self.sources: list[Path] = []
            self.target: Optional[dict] = None
            self.custom_payload: Optional[Path] = None
            self._temp_root = Path(tempfile.mkdtemp(prefix="badupdate_"))
            self._zip_cache: dict[Path, Path] = {}
            self.plan: Optional[DeployPlan] = None
            self.worker: Optional[DeployWorker] = None
            self._rescan_timer = QTimer(self)
            self._rescan_timer.setSingleShot(True)
            self._rescan_timer.setInterval(250)
            self._rescan_timer.timeout.connect(self._refresh_plan)

            self._build_ui()
            self._refresh_drives()
            self._refresh_plan()

        # -- UI ------------------------------------------------------------

        def _build_ui(self):
            central = QWidget()
            central.setObjectName("Central")
            self.setCentralWidget(central)
            outer = QVBoxLayout(central)
            outer.setContentsMargins(0, 0, 0, 0)

            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.NoFrame)
            content = QWidget()
            content.setStyleSheet("background: transparent;")
            layout = QVBoxLayout(content)
            layout.setContentsMargins(36, 28, 36, 36)
            layout.setSpacing(16)

            # Header
            header = QVBoxLayout()
            header.setSpacing(2)
            title = QLabel(APP_TITLE)
            title.setObjectName("Title")
            header.addWidget(title)
            subtitle = QLabel(
                "Sorts Grimdoomer's BadUpdate exploit files onto a FAT32 USB drive. "
                "Xbox 360 dashboard 17559 required — exploit is not persistent."
            )
            subtitle.setObjectName("Subtitle")
            subtitle.setWordWrap(True)
            header.addWidget(subtitle)
            layout.addLayout(header)

            # Sources
            src_card = _card()
            src_lay = QVBoxLayout(src_card)
            src_lay.setContentsMargins(18, 16, 18, 16)
            src_lay.setSpacing(10)
            src_lay.addWidget(_section_label("Sources"))
            self.drop_zone = DropZone()
            self.drop_zone.dropped.connect(self._add_sources)
            src_lay.addWidget(self.drop_zone)

            self.source_list = QListWidget()
            self.source_list.setFixedHeight(78)
            src_lay.addWidget(self.source_list)

            btn_row = QHBoxLayout()
            add_folder = QPushButton("Add Folder…")
            add_folder.setObjectName("Secondary")
            add_folder.clicked.connect(self._pick_folder)
            add_zip = QPushButton("Add ZIP…")
            add_zip.setObjectName("Secondary")
            add_zip.clicked.connect(self._pick_zip)
            remove = QPushButton("Remove")
            remove.setObjectName("Ghost")
            remove.clicked.connect(self._remove_source)
            btn_row.addWidget(add_folder)
            btn_row.addWidget(add_zip)
            btn_row.addWidget(remove)
            btn_row.addStretch()
            src_lay.addLayout(btn_row)
            layout.addWidget(src_card)

            # Target
            tgt_card = _card()
            tgt_lay = QVBoxLayout(tgt_card)
            tgt_lay.setContentsMargins(18, 16, 18, 16)
            tgt_lay.setSpacing(8)
            tgt_lay.addWidget(_section_label("Target USB Drive"))

            drive_row = QHBoxLayout()
            self.drive_combo = QComboBox()
            self.drive_combo.currentIndexChanged.connect(self._on_drive_changed)
            drive_row.addWidget(self.drive_combo, 1)
            refresh_btn = QPushButton("Refresh")
            refresh_btn.setObjectName("Ghost")
            refresh_btn.clicked.connect(self._refresh_drives)
            drive_row.addWidget(refresh_btn)
            tgt_lay.addLayout(drive_row)

            info_row = QHBoxLayout()
            self.drive_free_label = QLabel("")
            self.drive_free_label.setObjectName("Muted")
            info_row.addWidget(self.drive_free_label)
            info_row.addStretch()
            self.fs_badge = QLabel("—")
            self.fs_badge.setStyleSheet(
                "background-color:#1A1E28; color:#8B92A5; border-radius:5px; "
                "padding:3px 8px; font-size:10px; font-weight:600;"
            )
            info_row.addWidget(self.fs_badge)
            tgt_lay.addLayout(info_row)
            layout.addWidget(tgt_card)

            # Options
            opt_card = _card()
            opt_lay = QVBoxLayout(opt_card)
            opt_lay.setContentsMargins(18, 16, 18, 16)
            opt_lay.setSpacing(10)

            opt_lay.addWidget(_section_label("Exploit Entry Point"))
            self.entry_group = QButtonGroup(self)
            rb_rbb = QRadioButton("Rock Band Blitz (game exploit)")
            rb_rbb.setChecked(True)
            rb_av = QRadioButton("ABadAvatar (automatic avatar exploit)")
            self.entry_group.addButton(rb_rbb, 0)
            self.entry_group.addButton(rb_av, 1)
            self.entry_group.buttonToggled.connect(lambda *_: self._schedule_rescan())
            opt_lay.addWidget(rb_rbb)
            opt_lay.addWidget(rb_av)

            opt_lay.addWidget(_section_label("Payload (BadUpdatePayload/default.xex)"))
            self.payload_group = QButtonGroup(self)
            payload_buttons = [
                ("Auto-detect (FreeMyXe → XeUnshackle)", PAYLOAD_AUTO, True),
                ("FreeMyXe.xex", PAYLOAD_FREEMYXE, False),
                ("XeUnshackle.xex", PAYLOAD_XEUNSHACKLE, False),
                ("Custom .xex…", PAYLOAD_CUSTOM, False),
            ]
            self._payload_buttons: dict[str, QRadioButton] = {}
            for label, value, checked in payload_buttons:
                rb = QRadioButton(label)
                rb.setChecked(checked)
                self.payload_group.addButton(rb)
                self._payload_buttons[value] = rb
                opt_lay.addWidget(rb)
            self.payload_group.buttonToggled.connect(self._on_payload_changed)

            custom_row = QHBoxLayout()
            self.custom_label = QLabel("No custom payload selected")
            self.custom_label.setObjectName("Muted")
            custom_row.addWidget(self.custom_label, 1)
            custom_btn = QPushButton("Browse…")
            custom_btn.setObjectName("Secondary")
            custom_btn.clicked.connect(self._pick_custom_payload)
            custom_row.addWidget(custom_btn)
            opt_lay.addLayout(custom_row)

            opt_lay.addWidget(_section_label("Optional extras"))
            self.extra_checks: dict[str, QCheckBox] = {}
            extras = [
                ("aurora", "Aurora dashboard", True),
                ("launchini", "launch.ini", True),
                ("dashlaunch", "Applications/DashLaunch", True),
                ("applications", "Other Applications", False),
                ("games", "Games folder", False),
                ("emulators", "Emulators folder", False),
                ("systemupdate", "$SystemUpdate (avatar update)", False),
            ]
            grid = QHBoxLayout()
            col1 = QVBoxLayout()
            col2 = QVBoxLayout()
            for i, (key, label, checked) in enumerate(extras):
                cb = QCheckBox(label)
                cb.setChecked(checked)
                cb.toggled.connect(lambda *_: self._schedule_rescan())
                self.extra_checks[key] = cb
                (col1 if i % 2 == 0 else col2).addWidget(cb)
            grid.addLayout(col1)
            grid.addLayout(col2)
            opt_lay.addLayout(grid)
            layout.addWidget(opt_card)

            # Plan
            plan_card = _card()
            plan_lay = QVBoxLayout(plan_card)
            plan_lay.setContentsMargins(18, 16, 18, 16)
            plan_lay.setSpacing(8)
            plan_header = QHBoxLayout()
            plan_header.addWidget(_section_label("Deployment Plan"))
            plan_header.addStretch()
            self.plan_summary = QLabel("")
            self.plan_summary.setObjectName("Muted")
            plan_header.addWidget(self.plan_summary)
            plan_lay.addLayout(plan_header)

            self.plan_tree = QTreeWidget()
            self.plan_tree.setHeaderLabels(["Action", "Destination", "Source", "Note"])
            self.plan_tree.setColumnWidth(0, 76)
            self.plan_tree.setColumnWidth(1, 330)
            self.plan_tree.setColumnWidth(2, 260)
            self.plan_tree.setMinimumHeight(240)
            self.plan_tree.setRootIsDecorated(False)
            self.plan_tree.setAlternatingRowColors(False)
            plan_lay.addWidget(self.plan_tree)

            self.warning_label = QLabel("")
            self.warning_label.setWordWrap(True)
            self.warning_label.setStyleSheet("color:#F59E0B; font-size:11px;")
            plan_lay.addWidget(self.warning_label)

            self.missing_label = QLabel("")
            self.missing_label.setWordWrap(True)
            self.missing_label.setStyleSheet("color:#EF4444; font-size:11px;")
            plan_lay.addWidget(self.missing_label)
            layout.addWidget(plan_card)

            # Action
            act_card = _card()
            act_lay = QVBoxLayout(act_card)
            act_lay.setContentsMargins(18, 16, 18, 16)
            act_lay.setSpacing(10)

            self.overwrite_cb = QCheckBox("Overwrite existing files on the drive")
            self.overwrite_cb.setChecked(True)
            act_lay.addWidget(self.overwrite_cb)

            self.deploy_btn = QPushButton("Deploy to USB")
            self.deploy_btn.setObjectName("Primary")
            self.deploy_btn.setMinimumHeight(50)
            self.deploy_btn.clicked.connect(self._on_deploy)
            act_lay.addWidget(self.deploy_btn)

            self.progress_bar = QProgressBar()
            self.progress_bar.setRange(0, 1000)
            self.progress_bar.setValue(0)
            act_lay.addWidget(self.progress_bar)

            self.status_label = QLabel("Ready")
            self.status_label.setObjectName("Muted")
            act_lay.addWidget(self.status_label)

            self.log_view = QTextEdit()
            self.log_view.setReadOnly(True)
            self.log_view.setFixedHeight(130)
            act_lay.addWidget(self.log_view)
            layout.addWidget(act_card)

            layout.addStretch()
            scroll.setWidget(content)
            outer.addWidget(scroll)

        # -- sources -------------------------------------------------------

        def _pick_folder(self):
            folder = QFileDialog.getExistingDirectory(self, "Select folder with BadUpdate files")
            if folder:
                self._add_sources([folder])

        def _pick_zip(self):
            path, _ = QFileDialog.getOpenFileName(self, "Select BadUpdate ZIP", "", "ZIP files (*.zip)")
            if path:
                self._add_sources([path])

        def _add_sources(self, paths: Iterable[str]):
            changed = False
            for raw in paths:
                p = Path(raw)
                if p.is_file() and p.suffix.lower() == ".zip":
                    if p not in self.sources:
                        self.sources.append(p)
                        changed = True
                elif p.is_dir():
                    if p not in self.sources:
                        self.sources.append(p)
                        changed = True
            if changed:
                self._render_sources()
                self._schedule_rescan()

        def _render_sources(self):
            self.source_list.clear()
            for p in self.sources:
                self.source_list.addItem(str(p))

        def _remove_source(self):
            row = self.source_list.currentRow()
            if 0 <= row < len(self.sources):
                self.sources.pop(row)
                self._render_sources()
                self._schedule_rescan()

        def _pick_custom_payload(self):
            path, _ = QFileDialog.getOpenFileName(self, "Select custom default.xex", "", "XEX files (*.xex)")
            if path:
                self.custom_payload = Path(path)
                self.custom_label.setText(self.custom_payload.name)
                self._payload_buttons[PAYLOAD_CUSTOM].setChecked(True)
                self._schedule_rescan()

        def _on_payload_changed(self):
            if self._payload_buttons[PAYLOAD_CUSTOM].isChecked():
                self.custom_label.setStyleSheet("color:#60A5FA; font-size:11px;")
            else:
                self.custom_label.setStyleSheet("color:#8B92A5; font-size:11px;")
            self._schedule_rescan()

        # -- target --------------------------------------------------------

        def _refresh_drives(self):
            self.drive_combo.blockSignals(True)
            self.drive_combo.clear()
            drives = detect_drives()
            if not drives:
                self.drive_combo.addItem("No drives detected", None)
                self.drive_combo.setEnabled(False)
            else:
                for d in drives:
                    label = d["label"] + ("" if d["removable"] else " (fixed)")
                    self.drive_combo.addItem(label, d)
                self.drive_combo.setEnabled(True)
            self.drive_combo.blockSignals(False)
            self._on_drive_changed(self.drive_combo.currentIndex())

        def _on_drive_changed(self, index: int):
            if index < 0:
                return
            data = self.drive_combo.itemData(index)
            if not isinstance(data, dict):
                self.target = None
                self.drive_free_label.setText("")
                self.fs_badge.setText("—")
                return
            self.target = data
            self.drive_free_label.setText(
                f"{format_size(data['free'])} free of {format_size(data['total'])}"
            )
            fat32 = is_fat32(Path(data["path"]))
            if fat32:
                self.fs_badge.setText("FAT32 · Ready")
                self.fs_badge.setStyleSheet(
                    "background-color:#0F3A2E; color:#10B981; border-radius:5px; "
                    "padding:3px 8px; font-size:10px; font-weight:600;"
                )
            else:
                self.fs_badge.setText("Not FAT32 · Reformat required")
                self.fs_badge.setStyleSheet(
                    "background-color:#3A1010; color:#EF4444; border-radius:5px; "
                    "padding:3px 8px; font-size:10px; font-weight:600;"
                )

        # -- plan ----------------------------------------------------------

        def _entry_point(self) -> str:
            return ENTRY_AVATAR if self.entry_group.checkedId() == 1 else ENTRY_RBB

        def _payload_mode(self) -> str:
            for mode, rb in self._payload_buttons.items():
                if rb.isChecked():
                    return mode
            return PAYLOAD_AUTO

        def _extras(self) -> dict[str, bool]:
            return {k: cb.isChecked() for k, cb in self.extra_checks.items()}

        def _schedule_rescan(self):
            self._rescan_timer.start()

        def _refresh_plan(self):
            if not self.sources:
                self.plan = None
                self.plan_tree.clear()
                self.plan_summary.setText("")
                self.warning_label.setText("")
                self.missing_label.setText("")
                return
            plan = build_plan(
                self.sources,
                self._entry_point(),
                self._payload_mode(),
                self.custom_payload,
                self._extras(),
                self._temp_root,
                self._zip_cache,
            )
            self.plan = plan
            self._render_plan(plan)

        def _render_plan(self, plan: DeployPlan):
            self.plan_tree.clear()
            colors = {
                "copy": QColor("#10B981"),
                "warn": QColor("#F59E0B"),
                "generate": QColor("#60A5FA"),
                "skip": QColor("#6B7280"),
            }
            for item in plan.items:
                it = QTreeWidgetItem([
                    item.action.upper(),
                    item.dest,
                    str(item.source) if item.source else "(generated)",
                    item.note,
                ])
                color = colors.get(item.action, QColor("#E5E7EB"))
                for col in range(4):
                    it.setForeground(col, color)
                self.plan_tree.addTopLevelItem(it)
            for src, reason in plan.ignored:
                it = QTreeWidgetItem(["IGNORED", "", str(src), reason])
                for col in range(4):
                    it.setForeground(col, QColor("#4A5060"))
                self.plan_tree.addTopLevelItem(it)

            self.plan_summary.setText(
                f"{len(plan.copy_items)} file(s) · {format_size(plan.total_bytes)}"
            )
            warnings = list(plan.warnings)
            if plan.missing_required:
                warnings.append("Missing required files: " + ", ".join(plan.missing_required))
            self.warning_label.setText("\n".join(warnings))
            self.missing_label.setText("")

        # -- deploy --------------------------------------------------------

        def _on_deploy(self):
            if self.worker is not None and self.worker.isRunning():
                self.worker.cancel()
                self.deploy_btn.setText("Cancelling…")
                return
            if not self.sources:
                QMessageBox.warning(self, "No sources", "Add at least one folder or zip.")
                return
            if not self.target:
                QMessageBox.warning(self, "No drive", "Select a target USB drive.")
                return
            if self.plan is None or not self.plan.copy_items:
                QMessageBox.warning(self, "Empty plan", "Nothing to deploy.")
                return

            target_path = Path(self.target["path"])
            if not is_fat32(target_path):
                answer = QMessageBox.warning(
                    self,
                    "Not FAT32",
                    "The Xbox 360 only reads FAT32 USB drives.\n"
                    "Reformat the drive to FAT32 before using it on the console.\n\n"
                    "Continue anyway?",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                if answer != QMessageBox.Yes:
                    return

            if self.plan.missing_required:
                missing = "\n".join("• " + m for m in self.plan.missing_required)
                answer = QMessageBox.warning(
                    self,
                    "Required files missing",
                    "The exploit may not work:\n\n" + missing + "\n\nContinue anyway?",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                if answer != QMessageBox.Yes:
                    return

            self.log_view.clear()
            self.progress_bar.setValue(0)
            self.status_label.setText("Deploying…")
            self.deploy_btn.setText("Stop")
            self.deploy_btn.setStyleSheet(
                "background-color:#EF4444; color:white; border:none; border-radius:10px; "
                "padding:14px 22px; font-size:14px; font-weight:600;"
            )

            self.worker = DeployWorker(
                self.plan, target_path, self.overwrite_cb.isChecked(), self
            )
            self.worker.progress.connect(self._on_progress)
            self.worker.log.connect(self._on_log)
            self.worker.finished_ok.connect(self._on_finished)
            self.worker.start()

        def _on_progress(self, message: str, done: int, total: int):
            self.status_label.setText(message)
            if total > 0:
                self.progress_bar.setValue(int((done / total) * 1000))

        def _on_log(self, message: str):
            self.log_view.append(message)
            sb = self.log_view.verticalScrollBar()
            sb.setValue(sb.maximum())

        def _on_finished(self, ok: bool, message: str):
            self.deploy_btn.setText("Deploy to USB")
            self.deploy_btn.setStyleSheet("")
            self.deploy_btn.setObjectName("Primary")
            self.deploy_btn.style().polish(self.deploy_btn)
            self.status_label.setText(message)
            self.worker = None

            if ok and self.target:
                missing = verify_drive(Path(self.target["path"]), self._entry_point())
                if missing:
                    QMessageBox.warning(
                        self,
                        "Deployed with warnings",
                        message + "\n\nMissing after copy:\n• " + "\n• ".join(missing),
                    )
                else:
                    QMessageBox.information(
                        self,
                        "Done",
                        message + "\n\nThe USB drive is ready for the Xbox 360.\n"
                        "Boot to dashboard 17559, sign in with a local profile and launch the entry point.",
                    )
            elif not ok:
                QMessageBox.warning(self, "Deployment", message)

        # -- lifecycle -----------------------------------------------------

        def closeEvent(self, event):
            if self.worker is not None and self.worker.isRunning():
                self.worker.cancel()
                self.worker.wait(2000)
            try:
                shutil.rmtree(self._temp_root, ignore_errors=True)
            except Exception:
                pass
            super().closeEvent(event)

    def run_gui() -> int:
        app = QApplication(sys.argv)
        app.setStyleSheet(QSS)
        window = BadUpdateDeployer()
        window.show()
        return app.exec()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="BadUpdate USB deployer (CLI)")
    parser.add_argument("--source", action="append", default=[], help="Folder or .zip (repeatable)")
    parser.add_argument("--drive", required=True, help="Target USB root")
    parser.add_argument("--entry", choices=[ENTRY_RBB, ENTRY_AVATAR], default=ENTRY_RBB)
    parser.add_argument(
        "--payload",
        choices=[PAYLOAD_AUTO, PAYLOAD_FREEMYXE, PAYLOAD_XEUNSHACKLE, PAYLOAD_CUSTOM],
        default=PAYLOAD_AUTO,
    )
    parser.add_argument("--custom-payload", help="Path to a custom default.xex")
    parser.add_argument("--no-aurora", action="store_true")
    parser.add_argument("--no-launchini", action="store_true")
    parser.add_argument("--no-dashlaunch", action="store_true")
    parser.add_argument("--include-games", action="store_true")
    parser.add_argument("--include-emulators", action="store_true")
    parser.add_argument("--include-systemupdate", action="store_true")
    parser.add_argument("--no-overwrite", action="store_true")
    parser.add_argument("--deploy", action="store_true", help="Actually copy files")
    parser.add_argument("--json", action="store_true", help="Print plan as JSON")
    args = parser.parse_args(argv)

    sources = [Path(s) for s in args.source]
    if not sources:
        parser.error("at least one --source is required")

    extras = {
        "aurora": not args.no_aurora,
        "launchini": not args.no_launchini,
        "dashlaunch": not args.no_dashlaunch,
        "applications": False,
        "games": args.include_games,
        "emulators": args.include_emulators,
        "systemupdate": args.include_systemupdate,
    }
    custom = Path(args.custom_payload) if args.custom_payload else None
    temp_root = Path(tempfile.mkdtemp(prefix="badupdate_cli_"))

    try:
        plan = build_plan(
            sources, args.entry, args.payload, custom, extras, temp_root
        )

        if args.json:
            import json
            print(json.dumps({
                "items": [
                    {"action": i.action, "dest": i.dest, "source": str(i.source) if i.source else None, "note": i.note}
                    for i in plan.items
                ],
                "ignored": [{"source": str(s), "reason": r} for s, r in plan.ignored],
                "warnings": plan.warnings,
                "missing_required": plan.missing_required,
            }, indent=2))
            return 0 if not plan.missing_required else 2

        print(f"Plan: {len(plan.copy_items)} file(s), {format_size(plan.total_bytes)}")
        for item in plan.items:
            print(f"  [{item.action.upper():8}] {item.dest}  <-  {item.source or '(generated)'}")
            if item.note:
                print(f"             {item.note}")
        for src, reason in plan.ignored:
            print(f"  [IGNORED ] {src}  ({reason})")
        for w in plan.warnings:
            print(f"WARNING: {w}")
        for m in plan.missing_required:
            print(f"MISSING: {m}")

        if not args.deploy:
            print("\nDry run. Pass --deploy to copy.")
            return 0 if not plan.missing_required else 2

        target = Path(args.drive)
        target.mkdir(parents=True, exist_ok=True)
        copied = 0
        for item in plan.copy_items:
            dest = target / item.dest
            dest.parent.mkdir(parents=True, exist_ok=True)
            if item.action == "generate":
                dest.write_bytes(b"BadUpdate\n")
                copied += 1
                print(f"✓ generated {item.dest}")
                continue
            if dest.exists() and args.no_overwrite:
                print(f"↷ skipped {item.dest}")
                continue
            assert item.source is not None
            shutil.copy2(item.source, dest)
            copied += 1
            print(f"✓ {item.dest}")

        missing = verify_drive(target, args.entry)
        print(f"\nCopied {copied} file(s).")
        if missing:
            print("Missing after copy: " + ", ".join(missing))
            return 2
        print("Drive verified.")
        return 0
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> int:
    if "--cli" in sys.argv:
        argv = [a for a in sys.argv[1:] if a != "--cli"]
        return run_cli(argv)
    if not _QT_AVAILABLE:
        print("PySide6 is not installed. Install it or run with --cli.", file=sys.stderr)
        return 1
    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())