#!/usr/bin/env python3
"""Local guided web UI for oneclick.sh (single file, Python stdlib only).

Usage:
    python3 ui.py [--no-browser] [--port N]

Serves a wizard on 127.0.0.1 that shows the device lock/root state and drives
./oneclick.sh with live output, Continue buttons for the two TV prompts, and a
cooperative Cancel button that never interrupts a fastboot flash.
"""

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
ONECLICK = ROOT / "oneclick.sh"
DIST = ROOT / "dist"
ALLOWED_CMDS = ("status", "unlock", "root", "auto")
VARIANTS = ("31.1", "30.7")
SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
NET_RE = re.compile(r"^[A-Za-z0-9._-]+:\d{1,5}$")
PROPS_TTL = 1.5

TOKEN = secrets.token_urlsafe(18)
ADB = os.environ.get("ADB") or "adb"
FASTBOOT = os.environ.get("FASTBOOT") or "fastboot"
BASH = shutil.which("bash") or "/bin/bash"

JOB_LOCK = threading.Lock()
CURRENT_JOB = None


def tool_exists(cmd):
    if os.path.sep in cmd:
        return os.path.isfile(cmd) and os.access(cmd, os.X_OK)
    return shutil.which(cmd) is not None


def run_cmd(argv, timeout):
    """Run a command with a timeout; return (rc, combined output)."""
    try:
        p = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
        )
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        out = exc.output or b""
        if isinstance(out, str):
            out = out.encode("utf-8", "replace")
        return 124, out.decode("utf-8", "replace") + "\n(timeout)"
    except OSError as exc:
        return 127, str(exc)


_DETAIL_CACHE = {}
_DETAIL_LOCK = threading.Lock()


def invalidate_details():
    with _DETAIL_LOCK:
        _DETAIL_CACHE.clear()


def get_details(serial):
    now = time.time()
    with _DETAIL_LOCK:
        hit = _DETAIL_CACHE.get(serial)
        if hit and now - hit[0] < PROPS_TTL:
            return dict(hit[1])

    keys = (
        "ro.product.device",
        "ro.build.fingerprint",
        "ro.serialno",
        "ro.boot.slot_suffix",
        "ro.bootloader",
        "ro.boot.flash.locked",
        "ro.boot.verifiedbootstate",
        "ro.boot.vbmeta.device_state",
        "sys.boot_completed",
    )
    script = "; ".join("echo %s=$(getprop %s)" % (k, k) for k in keys)
    script += "; echo selinux=$(getenforce 2>/dev/null)"
    _, out = run_cmd([ADB, "-s", serial, "shell", script], timeout=5)
    props = {}
    for line in out.replace("\r", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if k in keys or k == "selinux":
                props[k] = v.strip()

    _, root_out = run_cmd(
        [
            ADB,
            "-s",
            serial,
            "shell",
            "su -c id 2>/dev/null || /debug_ramdisk/su -c id 2>/dev/null",
        ],
        timeout=4,
    )
    root_id = ""
    for line in root_out.replace("\r", "").splitlines():
        if "uid=0" in line:
            root_id = line.strip()
            break

    fp = props.get("ro.build.fingerprint", "")
    details = {
        "serial": props.get("ro.serialno") or serial,
        "transport": serial,
        "product": props.get("ro.product.device", ""),
        "fingerprint": fp,
        "slot": props.get("ro.boot.slot_suffix", ""),
        "bootloader": props.get("ro.bootloader", ""),
        "locked": props.get("ro.boot.flash.locked", ""),
        "verifiedbootstate": props.get("ro.boot.verifiedbootstate", ""),
        "vbmeta_state": props.get("ro.boot.vbmeta.device_state", ""),
        "selinux": props.get("selinux", ""),
        "boot_completed": props.get("sys.boot_completed", ""),
        "rooted": bool(root_id),
        "root_id": root_id,
        "supported": ("15016191" in fp) or ("15640252" in fp),
    }
    with _DETAIL_LOCK:
        _DETAIL_CACHE[serial] = (time.time(), dict(details))
    return details


def list_adb_devices():
    if not tool_exists(ADB):
        return []
    _, out = run_cmd([ADB, "devices", "-l"], timeout=4)
    devices = []
    for raw in out.splitlines():
        line = raw.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        dev = {"serial": parts[0], "state": parts[1]}
        for tok in parts[2:]:
            if tok.startswith("model:"):
                dev["model"] = tok.split(":", 1)[1]
        devices.append(dev)
    return devices


def compute_state(serial_filter=None):
    adb_ok = tool_exists(ADB)
    fastboot_ok = tool_exists(FASTBOOT)
    variants = {}
    for v in VARIANTS:
        variants[v] = {
            "apk": (DIST / ("Magisk-v%s.apk" % v)).is_file(),
            "img": (DIST / ("new-boot-%s.img" % v)).is_file(),
        }

    with JOB_LOCK:
        job_snap = CURRENT_JOB.snapshot() if CURRENT_JOB else None

    state = {
        "phase": "no_device",
        "device": None,
        "devices": [],
        "tools": {"adb": adb_ok, "fastboot": fastboot_ok},
        "variants": variants,
        "supported_fingerprints": ["15016191", "15640252"],
        "job": job_snap,
    }
    if not adb_ok:
        state["phase"] = "no_tools"
        return state

    devices = list_adb_devices()
    state["devices"] = devices
    selected = None
    if serial_filter:
        for d in devices:
            if d["serial"] == serial_filter:
                selected = d
                break
    if selected is None:
        for d in devices:
            if d["state"] == "device":
                selected = d
                break
    if selected is None and devices:
        selected = devices[0]
    if selected is None:
        return state

    if selected["state"] == "unauthorized":
        state["phase"] = "unauthorized"
        state["device"] = {
            "transport": selected["serial"],
            "model": selected.get("model", ""),
            "state": "unauthorized",
        }
        return state
    if selected["state"] != "device":
        state["phase"] = "offline"
        state["device"] = {
            "transport": selected["serial"],
            "model": selected.get("model", ""),
            "state": selected["state"],
        }
        return state

    det = get_details(selected["serial"])
    det["state"] = "device"
    det["model"] = selected.get("model", det.get("model", ""))
    state["device"] = det
    if det["locked"] == "0":
        state["phase"] = "rooted" if det["rooted"] else "unlocked"
    elif det["locked"] == "1":
        state["phase"] = "locked"
    else:
        state["phase"] = "unknown"
    return state


class Job:
    def __init__(self, cmd, variant, argv):
        self.cmd = cmd
        self.variant = variant
        self.argv = argv
        self.started = time.time()
        self.lock = threading.Lock()
        self.raw = ""
        self.finished = False
        self.exit_code = None
        self.cancel_requested = False
        self.critical = False
        self.awaiting_input = False
        self.inputs_sent = 0
        self.cancel_dir = tempfile.mkdtemp(prefix="oneclick-ui-")
        self.cancel_file = os.path.join(self.cancel_dir, "cancel")

        env = os.environ.copy()
        env["ONECLICK_UI"] = "1"
        env["ONECLICK_CANCEL_FILE"] = self.cancel_file
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            argv,
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()

    def _recompute(self):
        markers = re.findall(r"@@ONECLICK:critical=(begin|end)", self.raw)
        self.critical = bool(markers) and markers[-1] == "begin"
        prompts = len(re.findall(r"Press Enter", self.raw))
        self.awaiting_input = (not self.finished) and prompts > self.inputs_sent

    def _reader(self):
        fd = self.proc.stdout.fileno()
        try:
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", "replace")
                with self.lock:
                    self.raw += text
                    if len(self.raw) > 512000:
                        self.raw = self.raw[-512000:]
                    self._recompute()
        except OSError:
            pass
        rc = self.proc.wait()
        with self.lock:
            self.exit_code = rc
            self.finished = True
            self.awaiting_input = False
            self.critical = False
        try:
            self.proc.stdout.close()
        except OSError:
            pass
        shutil.rmtree(self.cancel_dir, ignore_errors=True)
        invalidate_details()

    def _display_log(self):
        return re.sub(r"(?m)^@@ONECLICK:[^\n]*\n?", "", self.raw)

    def snapshot(self):
        with self.lock:
            log = self._display_log()
            cancelled = self.finished and (
                self.exit_code == 130
                or (self.cancel_requested and self.exit_code != 0)
            )
            return {
                "id": id(self),
                "cmd": self.cmd,
                "variant": self.variant,
                "running": not self.finished,
                "exit_code": self.exit_code,
                "cancelled": cancelled,
                "cancel_requested": self.cancel_requested,
                "critical": self.critical,
                "awaiting_input": self.awaiting_input,
                "log": log,
                "started": self.started,
            }

    def send_input(self):
        with self.lock:
            if self.finished or self.inputs_sent >= len(
                re.findall(r"Press Enter", self.raw)
            ):
                return False
            try:
                self.proc.stdin.write(b"\n")
                self.proc.stdin.flush()
            except (OSError, ValueError):
                return False
            self.inputs_sent += 1
            self._recompute()
            return True

    def request_cancel(self):
        with self.lock:
            if self.finished:
                return False, "job already finished"
            if self.cancel_requested:
                return True, "cancel already requested"
            if self.cmd != "status" and self.critical:
                return False, "cancel is unavailable during the fastboot flash"
            self.cancel_requested = True
            try:
                self.proc.stdin.flush()
            except (OSError, ValueError):
                pass
            if self.cmd == "status":
                kill_now = True
            else:
                kill_now = False
                try:
                    Path(self.cancel_file).touch()
                except OSError:
                    pass
        if kill_now:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except OSError:
                pass
        return True, "ok"


def current_job():
    with JOB_LOCK:
        return CURRENT_JOB


def start_job(cmd, variant, argv):
    global CURRENT_JOB
    with JOB_LOCK:
        if CURRENT_JOB is not None and not CURRENT_JOB.finished:
            return None
        invalidate_details()
        CURRENT_JOB = Job(cmd, variant, argv)
        return CURRENT_JOB


def shutdown_job():
    job = current_job()
    if job is None or job.finished:
        return
    ok, _ = job.request_cancel()
    # If a critical fastboot section is in progress, wait for it to finish
    # before asking again to cancel.
    deadline = time.time() + 180
    while not job.finished and job.critical and time.time() < deadline:
        time.sleep(0.25)
    if not job.finished:
        job.request_cancel()
    job.thread.join(timeout=5)


HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ONN 4K Pro — Unlock + Root</title>
<style>
:root {
  --bg: #0b0e14;
  --panel: #111621;
  --panel-2: #161d2b;
  --line: #263145;
  --text: #e8edf5;
  --muted: #8c9bb3;
  --amber: #f5b942;
  --amber-bg: rgba(245, 185, 66, .14);
  --blue: #4aa8ff;
  --blue-bg: rgba(74, 168, 255, .14);
  --green: #3ddc97;
  --green-bg: rgba(61, 220, 151, .14);
  --red: #ff6b6b;
  --red-bg: rgba(255, 107, 107, .14);
  --radius: 14px;
  font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0; min-height: 100vh; color: var(--text);
  background:
    radial-gradient(900px 450px at 15% -10%, rgba(74, 168, 255, .16), transparent 60%),
    radial-gradient(700px 360px at 100% 0%, rgba(61, 220, 151, .10), transparent 55%),
    var(--bg);
}
.wrap { max-width: 920px; margin: 0 auto; padding: 26px 18px 60px; }
header { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }
.brand { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.brand strong { font-size: 20px; letter-spacing: .2px; }
.brand span { color: var(--muted); font-size: 13px; }
.badge { font-size: 11px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); border: 1px solid var(--line); border-radius: 999px; padding: 4px 9px; }

.statusbar { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-bottom: 14px; }
.pill { display: inline-flex; align-items: center; gap: 9px; font-weight: 800; letter-spacing: .04em; font-size: 13px; padding: 10px 15px; border-radius: 999px; border: 1px solid var(--line); background: var(--panel); }
.pill .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--muted); }
.pill.locked { color: var(--amber); background: var(--amber-bg); border-color: rgba(245,185,66,.4); }
.pill.locked .dot { background: var(--amber); }
.pill.unlocked { color: var(--blue); background: var(--blue-bg); border-color: rgba(74,168,255,.4); }
.pill.unlocked .dot { background: var(--blue); }
.pill.rooted { color: var(--green); background: var(--green-bg); border-color: rgba(61,220,151,.4); }
.pill.rooted .dot { background: var(--green); }
.pill.warn { color: var(--amber); background: var(--amber-bg); border-color: rgba(245,185,66,.35); }
.pill.warn .dot { background: var(--amber); }
.pill.error { color: var(--red); background: var(--red-bg); border-color: rgba(255,107,107,.4); }
.pill.error .dot { background: var(--red); }
.pill.neutral { color: var(--muted); }
.device-meta { color: var(--muted); font-size: 13px; }
.device-meta code { color: var(--text); }
.unsupported { color: var(--red); font-weight: 700; font-size: 12px; }

.stepper { list-style: none; display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; padding: 0; margin: 0 0 18px; }
.stepper li { position: relative; display: flex; align-items: center; gap: 10px; padding: 11px 13px; border: 1px solid var(--line); border-radius: 12px; background: var(--panel); color: var(--muted); font-size: 13px; font-weight: 600; }
.stepper .num { display: grid; place-items: center; width: 24px; height: 24px; border-radius: 50%; border: 1px solid var(--line); font-size: 12px; font-weight: 800; flex: none; }
.stepper li.active { color: var(--text); border-color: rgba(74,168,255,.55); background: linear-gradient(180deg, rgba(74,168,255,.12), rgba(17,22,33,.9)); }
.stepper li.active .num { border-color: var(--blue); color: var(--blue); }
.stepper li.done { color: var(--green); border-color: rgba(61,220,151,.35); }
.stepper li.done .num { border-color: var(--green); color: var(--green); background: var(--green-bg); }

.card { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 18px; margin-bottom: 14px; box-shadow: 0 10px 28px rgba(0,0,0,.22); }
.card h2 { font-size: 15px; letter-spacing: .05em; text-transform: uppercase; margin: 0 0 10px; color: var(--text); display: flex; align-items: center; gap: 9px; }
.card h2 .tag { font-size: 11px; letter-spacing: .06em; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--line); color: var(--muted); font-weight: 700; }
.card p { color: var(--muted); font-size: 14px; line-height: 1.55; margin: 8px 0; }
.card ol, .card ul { margin: 8px 0 0; padding-left: 20px; color: var(--muted); font-size: 14px; line-height: 1.65; }
.card li strong { color: var(--text); }
.card.dim { opacity: .62; }
.card .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 12px; }
.note { border-left: 3px solid var(--line); padding: 8px 12px; background: var(--panel-2); border-radius: 8px; font-size: 13px; color: var(--muted); }
.note.warn { border-color: var(--amber); color: #f3dfb7; background: var(--amber-bg); }
.note.ok { border-color: var(--green); color: #c7f5e0; background: var(--green-bg); }
.note.bad { border-color: var(--red); color: #ffd2d2; background: var(--red-bg); }

label { font-size: 12px; color: var(--muted); font-weight: 600; }
input[type=text], select {
  background: var(--panel-2); color: var(--text); border: 1px solid var(--line);
  border-radius: 10px; padding: 9px 11px; font-size: 14px; min-width: 0;
}
input[type=text] { width: 190px; }
input[type=text]:focus, select:focus, button:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }

button { font: inherit; cursor: pointer; border-radius: 10px; border: 1px solid var(--line); background: var(--panel-2); color: var(--text); padding: 10px 14px; font-weight: 650; font-size: 14px; transition: transform .08s ease, opacity .15s ease, background .15s ease; }
button:hover:not(:disabled) { background: #1e293c; }
button:active:not(:disabled) { transform: translateY(1px); }
button:disabled { opacity: .45; cursor: not-allowed; }
button.primary { background: linear-gradient(135deg, #2f8fff, #49c6ff); border-color: transparent; color: #04121f; font-weight: 800; }
button.primary:hover:not(:disabled) { background: linear-gradient(135deg, #3d9bff, #5ed0ff); }
button.danger { background: linear-gradient(135deg, #ffb84a, #ff8a4a); border-color: transparent; color: #211203; font-weight: 800; }
button.danger:hover:not(:disabled) { background: linear-gradient(135deg, #ffc35e, #ff9a5e); }
button.success { background: linear-gradient(135deg, #2ee08c, #52f0b0); border-color: transparent; color: #042114; font-weight: 800; }
button.small { padding: 7px 10px; font-size: 13px; }

.banner { padding: 11px 14px; border-radius: 12px; margin-bottom: 12px; font-size: 13px; border: 1px solid var(--line); background: var(--panel-2); color: var(--muted); }
.banner.bad { border-color: rgba(255,107,107,.45); background: var(--red-bg); color: #ffd2d2; }
.banner.warn { border-color: rgba(245,185,66,.45); background: var(--amber-bg); color: #f3dfb7; }
.banner.critical { border-color: rgba(255,107,107,.6); background: rgba(255,107,107,.18); color: #ffe1e1; font-weight: 700; }
.banner code { background: rgba(0,0,0,.28); padding: 2px 6px; border-radius: 6px; color: var(--text); }
.hidden { display: none !important; }

.jobbar { display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; padding: 12px 14px; border-radius: 12px; border: 1px solid var(--line); background: var(--panel); margin-bottom: 14px; }
.jobbar .jtext { font-size: 13px; font-weight: 650; }
.jobbar .jactions { display: flex; gap: 8px; flex-wrap: wrap; }
.jobbar.critical { border-color: rgba(255,107,107,.65); background: var(--red-bg); }
.jobbar.success { border-color: rgba(61,220,151,.5); background: var(--green-bg); }
.jobbar.error { border-color: rgba(255,107,107,.5); background: var(--red-bg); }
.jobbar.cancelled { border-color: rgba(245,185,66,.55); background: var(--amber-bg); }

.logwrap { background: #080b11; border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; margin-bottom: 14px; }
.logwrap header { margin: 0; padding: 10px 14px; border-bottom: 1px solid var(--line); background: var(--panel); display: flex; justify-content: space-between; align-items: center; }
.logwrap header span { font-size: 12px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); font-weight: 700; }
pre#log { margin: 0; padding: 12px 14px; min-height: 140px; max-height: 320px; overflow: auto; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.55; color: #c9d6ea; }
.privacy { color: var(--muted); font-size: 12px; text-align: center; margin-top: 18px; }

.modal-back { position: fixed; inset: 0; background: rgba(3, 6, 11, .72); display: grid; place-items: center; padding: 18px; z-index: 50; }
.modal { width: 100%; max-width: 460px; background: var(--panel); border: 1px solid var(--line); border-radius: 16px; padding: 20px; box-shadow: 0 24px 80px rgba(0,0,0,.55); }
.modal h3 { margin: 0 0 8px; font-size: 17px; }
.modal p { color: var(--muted); font-size: 14px; line-height: 1.55; }
.modal .row { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
.spinner { display: inline-block; width: 12px; height: 12px; border: 2px solid rgba(255,255,255,.25); border-top-color: var(--blue); border-radius: 50%; animation: spin .8s linear infinite; vertical-align: -2px; margin-right: 6px; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .spinner { animation: none; } button { transition: none; } }
@media (max-width: 640px) {
  .stepper { grid-template-columns: 1fr; }
  .wrap { padding: 18px 12px 40px; }
  input[type=text] { width: 100%; }
  .card .row { align-items: stretch; }
}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <strong>ONN 4K Pro</strong>
      <span>Unlock + Root guided setup</span>
    </div>
    <span class="badge">local · 127.0.0.1</span>
  </header>

  <div id="tool-banner" class="banner bad hidden"></div>

  <section class="statusbar" aria-live="polite">
    <div class="pill neutral" id="state-pill"><span class="dot"></span><span id="state-label">Checking…</span></div>
    <div class="device-meta" id="device-meta"></div>
  </section>

  <ol class="stepper" id="stepper" aria-label="Progress">
    <li data-step="1"><span class="num">1</span><span>Prepare TV &amp; connection</span></li>
    <li data-step="2"><span class="num">2</span><span>Unlock</span></li>
    <li data-step="3"><span class="num">3</span><span>Root</span></li>
  </ol>

  <div id="jobbar" class="jobbar hidden" role="status" aria-live="polite">
    <div class="jtext" id="jobtext"></div>
    <div class="jactions">
      <button id="btn-continue" class="primary small hidden" type="button">Continue</button>
      <button id="btn-cancel" class="small hidden" type="button">Cancel</button>
    </div>
  </div>

  <section class="card" id="card-prepare">
    <h2>1 · Prepare the TV <span class="tag" id="prep-tag">required</span></h2>
    <p>You only need to do this once. Both debugging toggles live in Developer options.</p>
    <ol>
      <li>On the TV: <strong>Settings → Device Preferences → About → Build</strong> — press <strong>7×</strong> to enable Developer options.</li>
      <li><strong>Settings → Device Preferences → Developer options</strong>: enable <strong>USB debugging</strong> (and <strong>Network debugging</strong> if using Wi‑Fi).</li>
      <li>Connect the box by <strong>USB data cable</strong> and accept <strong>“Allow USB debugging?”</strong> on the TV (tick Always allow). Keep this cable connected — fastboot needs it later.</li>
    </ol>
    <div class="row">
      <label for="device-select">Device</label>
      <select id="device-select" aria-label="Selected ADB device"></select>
      <label for="net-input">or network</label>
      <input id="net-input" type="text" placeholder="192.168.0.144:5555" autocomplete="off" spellcheck="false">
      <button id="btn-connect" type="button">Connect</button>
    </div>
    <p class="note" id="prep-hint">Waiting for an ADB device…</p>
    <p class="note" id="connect-result" hidden></p>
  </section>

  <section class="card" id="card-unlock">
    <h2>2 · Unlock <span class="tag" id="unlock-tag">pending</span></h2>
    <p>The stage‑6 payload flips the TEE verified‑boot lock state (1 → 0). On the next boot Android requires a <strong>Factory data reset</strong> — everything on the TV is erased.</p>
    <div class="note warn">Keep the TV remote handy. After the reboot choose <strong>Factory data reset</strong> in recovery, finish the setup wizard, then accept the ADB prompt again.</div>
    <div class="row">
      <button id="btn-unlock" class="danger" type="button">Unlock device (erases data)</button>
      <span id="unlock-note" class="device-meta"></span>
    </div>
  </section>

  <section class="card" id="card-root">
    <h2>3 · Root with Magisk <span class="tag" id="root-tag">pending</span></h2>
    <p>Flashes a Magisk‑patched <code>init_boot_a</code> over fastboot, installs the Magisk app, and verifies <code>su -c id</code>.</p>
    <div class="note warn">The USB cable must stay connected. Do not unplug the TV or cut power while fastboot is flashing.</div>
    <div class="row">
      <label for="variant-select">Variant</label>
      <select id="variant-select" aria-label="Magisk variant"></select>
      <button id="btn-root" class="success" type="button">Install Magisk root</button>
      <span id="root-note" class="device-meta"></span>
    </div>
  </section>

  <section class="logwrap">
    <header>
      <span>Activity log</span>
      <span id="log-state">idle</span>
    </header>
    <pre id="log" tabindex="0" aria-label="Command output"></pre>
  </section>

  <p class="privacy">Everything runs locally on this computer. The UI drives <code>oneclick.sh</code> and never sends data anywhere.</p>
</div>

<div id="modal-back" class="modal-back hidden" role="dialog" aria-modal="true" aria-labelledby="modal-title">
  <div class="modal">
    <h3 id="modal-title"></h3>
    <p id="modal-body"></p>
    <div class="row">
      <button id="modal-no" type="button">Cancel</button>
      <button id="modal-yes" type="button">Continue</button>
    </div>
  </div>
</div>

<script>
(function () {
  "use strict";
  const token = new URLSearchParams(location.search).get("t") || "";
  const $ = (id) => document.getElementById(id);
  const PHASES = {
    no_tools:     { label: "ADB TOOLS MISSING", cls: "error" },
    no_device:    { label: "NO DEVICE", cls: "neutral" },
    unauthorized: { label: "UNAUTHORIZED", cls: "warn" },
    offline:      { label: "DEVICE OFFLINE", cls: "warn" },
    unknown:      { label: "STATE UNKNOWN", cls: "warn" },
    locked:       { label: "LOCKED • NOT ROOTED", cls: "locked" },
    unlocked:     { label: "UNLOCKED • NOT ROOTED", cls: "unlocked" },
    rooted:       { label: "UNLOCKED + ROOTED", cls: "rooted" }
  };
  const CMD_LABEL = { status: "status check", unlock: "unlock", root: "Magisk root", auto: "unlock + root" };

  let state = null;
  let selectedSerial = "";
  let netAddr = "";
  let busySending = false;
  let lastLog = null;
  let lastJobId = null;
  let modalResolve = null;

  async function api(path, opts) {
    const o = opts || {};
    const headers = Object.assign({ "X-UI-Token": token }, o.headers || {});
    if (o.body) headers["Content-Type"] = "application/json";
    const res = await fetch(path + (path.includes("?") ? "&" : "?") + "t=" + encodeURIComponent(token), {
      method: o.method || "GET",
      headers,
      body: o.body ? JSON.stringify(o.body) : undefined,
      cache: "no-store"
    });
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      const msg = (data && (data.error || data.message)) || ("HTTP " + res.status);
      throw new Error(msg);
    }
    return data;
  }

  function showModal(title, body, yesLabel, yesClass) {
    return new Promise((resolve) => {
      modalResolve = resolve;
      $("modal-title").textContent = title;
      $("modal-body").textContent = body;
      $("modal-yes").textContent = yesLabel;
      $("modal-yes").className = yesClass || "primary";
      $("modal-back").classList.remove("hidden");
      $("modal-no").focus();
    });
  }
  function closeModal(answer) {
    $("modal-back").classList.add("hidden");
    if (modalResolve) { const r = modalResolve; modalResolve = null; r(answer); }
  }
  $("modal-no").addEventListener("click", () => closeModal(false));
  $("modal-yes").addEventListener("click", () => closeModal(true));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("modal-back").classList.contains("hidden")) closeModal(false);
  });

  function setPill(phase, supported) {
    const info = PHASES[phase] || PHASES.unknown;
    const pill = $("state-pill");
    pill.className = "pill " + info.cls;
    $("state-label").textContent = info.label;
    pill.title = supported === false ? "Unsupported build fingerprint" : "";
  }

  function renderState() {
    if (!state) return;
    const tools = state.tools || {};
    const phase = state.phase;
    const dev = state.device;
    const job = state.job;
    const running = !!(job && job.running);

    if (!tools.adb) {
      $("tool-banner").classList.remove("hidden");
      $("tool-banner").innerHTML = "<strong>Android platform-tools not found.</strong> Install adb &amp; fastboot first — macOS: <code>brew install --cask android-platform-tools</code> · Linux: download platform-tools from developer.android.com/tools/releases/platform-tools. Then restart <code>python3 ui.py</code>.";
    } else if (!tools.fastboot) {
      $("tool-banner").classList.remove("hidden");
      $("tool-banner").textContent = "adb found, but fastboot is missing — needed for the Magisk root flash. Install Android platform-tools.";
    } else {
      $("tool-banner").classList.add("hidden");
    }

    const supported = dev ? dev.supported !== false : true;
    setPill(phase, supported);

    const meta = $("device-meta");
    meta.textContent = "";
    if (dev) {
      const bits = [];
      if (dev.product) bits.push("product " + dev.product);
      if (dev.fingerprint) {
        const bm = dev.fingerprint.match(/(\d{8})/);
        bits.push("build " + (bm ? bm[1] : dev.fingerprint));
      }
      if (dev.slot) bits.push("slot " + dev.slot);
      if (dev.transport) bits.push("via " + dev.transport);
      bits.forEach((b, i) => {
        if (i) meta.appendChild(document.createTextNode(" · "));
        const c = document.createElement("code"); c.textContent = b; meta.appendChild(c);
      });
      if (!supported) {
        meta.appendChild(document.createTextNode(" · "));
        const s = document.createElement("span"); s.className = "unsupported";
        s.textContent = "UNSUPPORTED BUILD (needs 15016191 or 15640252)";
        meta.appendChild(s);
      }
      if (dev.locked !== undefined && dev.locked !== "") {
        meta.appendChild(document.createTextNode(" · "));
        const c = document.createElement("code");
        c.textContent = "flash.locked=" + (dev.locked || "?") + " · " + (dev.verifiedbootstate || "?") + (dev.rooted ? " · root uid 0" : "");
        meta.appendChild(c);
      }
    }

    // device select
    const devices = state.devices || [];
    const sel = $("device-select");
    const sig = devices.map(d => d.serial + ":" + d.state).join("|");
    if (sel.dataset.sig !== sig) {
      sel.dataset.sig = sig;
      sel.textContent = "";
      if (!devices.length) {
        const o = document.createElement("option"); o.value = ""; o.textContent = "no ADB devices"; sel.appendChild(o);
      }
      devices.forEach((d) => {
        const o = document.createElement("option");
        o.value = d.serial;
        o.textContent = d.serial + "  (" + d.state + ")";
        if (dev && d.serial === (dev.transport || dev.serial)) o.selected = true;
        sel.appendChild(o);
      });
    }
    if (dev) selectedSerial = dev.transport || dev.serial || selectedSerial;
    if (dev && netAddr && (dev.transport === netAddr)) {
      // network transport active
    } else if (dev && netAddr && dev.transport !== netAddr) {
      // USB selected while net was entered; keep net for commands only if still desired
    }

    // stepper
    const done1 = ["locked", "unlocked", "rooted"].includes(phase);
    const done2 = ["unlocked", "rooted"].includes(phase);
    const done3 = phase === "rooted";
    const steps = $("stepper").querySelectorAll("li");
    steps[0].className = done1 ? "done" : (["no_device", "unauthorized", "offline", "no_tools"].includes(phase) ? "active" : "pending");
    steps[1].className = done2 ? "done" : (phase === "locked" ? "active" : "pending");
    steps[2].className = done3 ? "done" : (phase === "unlocked" ? "active" : "pending");
    steps[0].querySelector(".num").textContent = done1 ? "✓" : "1";
    steps[1].querySelector(".num").textContent = done2 ? "✓" : "2";
    steps[2].querySelector(".num").textContent = done3 ? "✓" : "3";

    // prepare hints
    const prepHint = $("prep-hint");
    prepHint.className = "note";
    if (!tools.adb) {
      prepHint.className = "note bad";
      prepHint.textContent = "Install Android platform-tools to start.";
    } else if (phase === "no_device") {
      prepHint.textContent = "Waiting for an ADB device — connect the USB data cable, or enter IP:port above and click Connect.";
    } else if (phase === "unauthorized") {
      prepHint.className = "note warn";
      prepHint.textContent = "TV says UNAUTHORIZED — accept the “Allow USB debugging?” prompt on the TV (tick Always allow). If it never appears: Developer options → Revoke USB debugging authorizations, then reconnect.";
    } else if (phase === "offline") {
      prepHint.className = "note warn";
      prepHint.textContent = "Device is " + ((dev && dev.state) || "offline") + " — check the cable / network debugging, then reconnect.";
    } else {
      prepHint.className = "note ok";
      prepHint.textContent = "Device connected: " + (dev && dev.transport || "") + (dev && dev.product ? " · " + dev.product : "") + " · slot " + (dev && dev.slot || "?");
    }

    // unlock card
    const unlockTag = $("unlock-tag");
    const btnUnlock = $("btn-unlock");
    const unlockNote = $("unlock-note");
    const canUnlock = phase === "locked" && supported && !running;
    $("card-unlock").className = "card" + (done2 ? " dim" : "");
    if (done2) {
      unlockTag.textContent = "done ✓";
      btnUnlock.textContent = "Already unlocked";
      btnUnlock.disabled = true;
      unlockNote.textContent = "ro.boot.flash.locked=0 · " + (dev && dev.verifiedbootstate || "orange");
    } else if (phase === "locked") {
      unlockTag.textContent = supported ? "active" : "unsupported build";
      btnUnlock.textContent = "Unlock device (erases data)";
      btnUnlock.disabled = !canUnlock;
      unlockNote.textContent = !supported ? "Fingerprint not in supported list (15016191 / 15640252)." : (running ? "Wait for the current task to finish." : "");
    } else {
      unlockTag.textContent = "pending";
      btnUnlock.textContent = "Unlock device (erases data)";
      btnUnlock.disabled = true;
      unlockNote.textContent = "Connect a locked device first.";
    }

    // root card
    const rootTag = $("root-tag");
    const btnRoot = $("btn-root");
    const rootNote = $("root-note");
    const variantSel = $("variant-select");
    const variants = state.variants || {};
    const currentVariant = variantSel.value || "31.1";
    const vsig = JSON.stringify(variants);
    if (variantSel.dataset.sig !== vsig) {
      variantSel.dataset.sig = vsig;
      variantSel.textContent = "";
      Object.keys(variants).forEach((v) => {
        const info = variants[v];
        const o = document.createElement("option");
        o.value = v;
        o.textContent = "Magisk " + v + (info.apk && info.img ? "" : (info.img ? " (image only — APK not bundled)" : " (not available)"));
        if (!info.apk || !info.img) o.disabled = true;
        variantSel.appendChild(o);
      });
      variantSel.value = (variants["31.1"] && variants["31.1"].apk && variants["31.1"].img) ? "31.1" : "";
    }
    const vInfo = variants[variantSel.value] || {};
    const canRoot = phase === "unlocked" && supported && !running && vInfo.img && vInfo.apk;
    $("card-root").className = "card" + (done3 ? " dim" : "");
    if (done3) {
      rootTag.textContent = "done ✓";
      btnRoot.textContent = "Root installed";
      btnRoot.disabled = true;
      rootNote.textContent = dev && dev.root_id ? dev.root_id : "uid=0 · u:r:magisk:s0";
    } else if (phase === "unlocked") {
      rootTag.textContent = supported ? "active" : "unsupported build";
      btnRoot.textContent = "Install Magisk root";
      btnRoot.disabled = !canRoot;
      rootNote.textContent = !supported ? "Fingerprint not in supported list." : (canRoot ? "USB data cable required during fastboot flash." : (running ? "Wait for the current task to finish." : "Variant image or Magisk APK missing from dist/."));
    } else {
      rootTag.textContent = "pending";
      btnRoot.textContent = "Install Magisk root";
      btnRoot.disabled = true;
      rootNote.textContent = phase === "locked" ? "Unlock the device first." : "Unlock first.";
    }

    // job bar
    renderJob(job);

    // log
    const log = job && typeof job.log === "string" ? job.log : "";
    if (log !== lastLog) {
      lastLog = log;
      const pre = $("log");
      const nearBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 48;
      pre.textContent = log || "";
      if (nearBottom) pre.scrollTop = pre.scrollHeight;
    }
    $("log-state").textContent = running ? (job.cancel_requested ? "cancelling…" : "running…") : (job ? "finished (exit " + job.exit_code + ")" : "idle");

    // disable inputs while running
    $("btn-connect").disabled = running || !tools.adb;
    $("net-input").disabled = running;
    $("device-select").disabled = running;
    $("btn-continue").disabled = busySending || !job || !job.awaiting_input;
    const jobChanged = job && job.id !== lastJobId;
    if (jobChanged) lastJobId = job.id;
  }

  function renderJob(job) {
    const bar = $("jobbar");
    const text = $("jobtext");
    const cont = $("btn-continue");
    const cancel = $("btn-cancel");
    if (!job) {
      bar.className = "jobbar hidden";
      return;
    }
    bar.classList.remove("hidden");
    bar.className = "jobbar";

    if (job.running) {
      cont.classList.add("hidden");
      cancel.classList.remove("hidden");
      cancel.textContent = job.cancel_requested ? "Cancelling…" : "Cancel";
      if (job.cancel_requested) {
        text.textContent = "Cancelling safely — finishing the current command, nothing critical will be interrupted…";
        cancel.disabled = true;
        cancel.title = "Cancel requested";
      } else if (job.critical) {
        bar.classList.add("critical");
        text.textContent = "CRITICAL: fastboot in progress — do not unplug USB or power off the TV. Cancel is disabled until the flash completes.";
        cancel.disabled = true;
        cancel.title = "Cancel is unavailable during the fastboot flash";
      } else {
        text.textContent = "Running " + (CMD_LABEL[job.cmd] || job.cmd) + "…";
        cancel.disabled = false;
        cancel.title = "Stop at the next safe checkpoint";
      }
      if (job.awaiting_input) {
        cont.classList.remove("hidden");
        const tail = (job.log || "").slice(-600);
        cont.textContent = tail.includes("after Magisk setup") ? "I finished Magisk setup — continue" : "Reboot device now";
      }
      return;
    }

    // finished
    cont.classList.add("hidden");
    cancel.classList.add("hidden");
    if (job.cancelled) {
      bar.classList.add("cancelled");
      text.textContent = "Cancelled safely — no critical step was interrupted. Check the device state above and resume when ready.";
    } else if (job.exit_code === 0) {
      bar.classList.add("success");
      text.textContent = (CMD_LABEL[job.cmd] || job.cmd) + " completed successfully. Device state refreshed above.";
    } else {
      bar.classList.add("error");
      text.textContent = (CMD_LABEL[job.cmd] || job.cmd) + " stopped with error (exit " + job.exit_code + "). See the activity log or HOWTO.md troubleshooting.";
    }
  }

  async function poll() {
    try {
      const q = selectedSerial ? ("?serial=" + encodeURIComponent(selectedSerial)) : "";
      const s = await api("/api/state" + q);
      state = s;
      renderState();
    } catch (e) {
      $("log-state").textContent = "UI connection issue: " + e.message;
    }
  }
  async function loop() {
    await poll();
    setTimeout(loop, 1000);
  }

  $("device-select").addEventListener("change", () => {
    selectedSerial = $("device-select").value;
    poll();
  });
  $("variant-select").addEventListener("change", renderState);

  $("btn-connect").addEventListener("click", async () => {
    const val = $("net-input").value.trim();
    const out = $("connect-result");
    out.hidden = false;
    out.className = "note";
    if (!val) { out.textContent = "Enter the TV's IP:port first (e.g. 192.168.0.144:5555)."; return; }
    out.textContent = "Connecting to " + val + "…";
    try {
      const r = await api("/api/connect", { method: "POST", body: { net: val } });
      out.className = "note " + (r.ok ? "ok" : "bad");
      out.textContent = (r.output || (r.ok ? "connected" : "connection failed")).trim();
      if (r.ok) { netAddr = val; selectedSerial = val; poll(); }
    } catch (e) {
      out.className = "note bad";
      out.textContent = "Connect failed: " + e.message;
    }
  });

  function actionArg() {
    const sel = $("device-select");
    const serial = sel && sel.value ? sel.value : selectedSerial;
    // Pass --net only when the selected transport is the network one; after a
    // factory reset the device may have fallen back to USB, where re-running
    // `adb connect` would fail if network debugging is off.
    const net = (!serial && netAddr) ? netAddr : (serial && serial === netAddr ? netAddr : "");
    return {
      variant: $("variant-select").value || "31.1",
      serial: serial || "",
      net: net
    };
  }

  async function runJob(cmd) {
    try {
      const r = await api("/api/run", { method: "POST", body: Object.assign({ cmd: cmd }, actionArg()) });
      lastLog = null;
      state = state || {};
      state.job = r.job;
      renderState();
      poll();
    } catch (e) {
      alert("Could not start: " + e.message);
    }
  }

  $("btn-unlock").addEventListener("click", async () => {
    const ok = await showModal(
      "Unlock this device?",
      "This writes the AVB lock state 1 → 0 and reboots the TV. Android will require a FACTORY DATA RESET — all data on the TV will be erased. Your TV remote must be handy to select the reset during recovery.",
      "Unlock & erase data", "danger");
    if (ok) runJob("unlock");
  });

  $("btn-root").addEventListener("click", async () => {
    const ok = await showModal(
      "Flash Magisk‑patched init_boot?",
      "Fastboot will flash init_boot_a and reboot the TV. Keep the USB data cable connected and do not power off the TV during the flash. After boot, open Magisk on the TV and accept the superuser prompt for Shell.",
      "Flash & install root", "success");
    if (ok) runJob("root");
  });

  $("btn-continue").addEventListener("click", async () => {
    busySending = true;
    try {
      await api("/api/input", { method: "POST", body: {} });
    } catch (e) {
      $("jobtext").textContent = "Could not continue: " + e.message;
    } finally {
      busySending = false;
      poll();
    }
  });

  $("btn-cancel").addEventListener("click", async () => {
    const btn = $("btn-cancel");
    btn.disabled = true;
    try {
      await api("/api/cancel", { method: "POST", body: {} });
      poll();
    } catch (e) {
      btn.disabled = false;
      $("jobtext").textContent = "Cancel refused: " + e.message;
    }
  });

  loop();
})();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "onn-ui/1"

    def log_message(self, fmt, *args):
        pass

    def _auth(self, qs):
        if self.headers.get("X-UI-Token") == TOKEN:
            return True
        vals = qs.get("t", [])
        return bool(vals) and secrets.compare_digest(vals[0], TOKEN)

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if not self._auth(qs):
            self._send(403, "Forbidden — open the URL printed by ui.py", "text/plain")
            return
        if parsed.path == "/":
            csp = (
                "default-src 'none'; style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; connect-src 'self'; "
                "img-src data:; base-uri 'none'; form-action 'none'"
            )
            self._send(200, HTML, "text/html", {"Content-Security-Policy": csp})
            return
        if parsed.path == "/api/state":
            serial = qs.get("serial", [""])[0]
            serial = serial if SERIAL_RE.match(serial or "") else ""
            self._json(200, compute_state(serial or None))
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if not self._auth(qs):
            self._json(403, {"error": "forbidden"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 16384:
            self._json(400, {"error": "request too large"})
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}

        if parsed.path == "/api/run":
            self._handle_run(data)
        elif parsed.path == "/api/input":
            job = current_job()
            if job is None or not job.send_input():
                self._json(409, {"error": "no prompt is waiting for input"})
            else:
                self._json(200, {"ok": True, "job": job.snapshot()})
        elif parsed.path == "/api/cancel":
            job = current_job()
            if job is None:
                self._json(409, {"error": "no job is running"})
            else:
                ok, msg = job.request_cancel()
                if not ok:
                    self._json(409, {"error": msg})
                else:
                    self._json(200, {"ok": True, "message": msg, "job": job.snapshot()})
        elif parsed.path == "/api/connect":
            net = str(data.get("net") or "").strip()
            if not NET_RE.match(net):
                self._json(400, {"error": "network address must be IP:PORT"})
                return
            if not tool_exists(ADB):
                self._json(400, {"error": "adb not found"})
                return
            rc, out = run_cmd([ADB, "connect", net], timeout=15)
            ok = ("connected to" in out)
            invalidate_details()
            self._json(200, {"ok": ok, "output": out.strip() or ("exit %s" % rc)})
        else:
            self._json(404, {"error": "not found"})

    def _handle_run(self, data):
        cmd = str(data.get("cmd") or "status")
        if cmd not in ALLOWED_CMDS:
            self._json(400, {"error": "invalid command"})
            return
        variant = str(data.get("variant") or "31.1")
        if variant not in VARIANTS:
            self._json(400, {"error": "invalid variant"})
            return
        serial = str(data.get("serial") or "").strip()
        if serial and not SERIAL_RE.match(serial):
            self._json(400, {"error": "invalid serial"})
            return
        net = str(data.get("net") or "").strip()
        if net and not NET_RE.match(net):
            self._json(400, {"error": "invalid network address"})
            return
        if not ONECLICK.is_file():
            self._json(500, {"error": "oneclick.sh not found next to ui.py"})
            return

        argv = [BASH, str(ONECLICK)]
        if net:
            argv += ["--net", net]
        if serial:
            argv += ["--serial", serial]
        argv += ["--variant", variant, cmd]

        invalidate_details()
        job = start_job(cmd, variant, argv)
        if job is None:
            self._json(409, {"error": "another task is already running"})
            return
        self._json(200, {"ok": True, "job": job.snapshot()})


def main():
    parser = argparse.ArgumentParser(description="Local guided web UI for oneclick.sh")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    parser.add_argument("--port", type=int, default=0, help="port (default: random free port)")
    args = parser.parse_args()

    if not ONECLICK.is_file():
        print("ERROR: oneclick.sh not found next to ui.py", file=sys.stderr)
        sys.exit(1)

    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        print("ERROR: could not bind local port: %s" % exc, file=sys.stderr)
        sys.exit(1)
    server.daemon_threads = True
    port = server.server_address[1]
    url = "http://127.0.0.1:%d/?t=%s" % (port, TOKEN)

    print("ONN 4K Pro UI: %s" % url)
    print("Press Ctrl-C to stop.")
    if not args.no_browser:
        threading.Timer(0.25, lambda: webbrowser.open(url)).start()

    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping…")
    finally:
        shutdown_job()
        server.server_close()


if __name__ == "__main__":
    main()
