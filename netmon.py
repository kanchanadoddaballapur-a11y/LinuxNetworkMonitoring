#!/usr/bin/env python3
"""
netmon.py — Linux Network Activity Monitor (Python 3 Standard Library Only)

Monitors network interfaces via /proc/net/dev and /sys/class/net/<iface>/operstate,
checks internet reachability in a background thread, raises configurable alerts
with cooldowns, inspects top programs by established connections via `ss`, logs
samples to CSV, and optionally serves a live local web dashboard on 127.0.0.1.
"""

from __future__ import annotations

import argparse
import csv
import fcntl
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Constants & ANSI Colors
# ---------------------------------------------------------------------------

SPARK_CHARS = "▁▂▃▄▅▆▇█"
SIOCGIFADDR = 0x8915  # Linux ioctl request code to fetch IPv4 address

INTERNET_PROBE_TARGETS: List[Tuple[str, int]] = [
    ("8.8.8.8", 53),
    ("8.8.8.8", 443),
    ("1.1.1.1", 53),
    ("1.1.1.1", 443),
]

PROC_NET_DEV_PATH = "/proc/net/dev"
SYS_CLASS_NET_DIR = "/sys/class/net"

CSV_HEADERS = [
    "timestamp",
    "elapsed_s",
    "status",
    "interface",
    "state",
    "ipv4",
    "rx_kbps",
    "tx_kbps",
    "rx_bytes_delta",
    "tx_bytes_delta",
    "session_rx_bytes",
    "session_tx_bytes",
    "rx_errs",
    "tx_errs",
    "new_errs",
    "alerts_triggered",
]


class Ansi:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    BOLD_RED = "\033[1;91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


def colorize(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{Ansi.RESET}"


# ---------------------------------------------------------------------------
# Formatting Helpers
# ---------------------------------------------------------------------------

def format_bytes(num_bytes: float) -> str:
    """Format byte counts into human-readable units."""
    val = float(max(0.0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def format_speed_kbps(kbps: float) -> str:
    """Format speed given in KB/s (1024 B/s) cleanly."""
    if kbps >= 1024.0:
        return f"{kbps / 1024.0:.2f} MB/s"
    return f"{kbps:.1f} KB/s"


def format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    hrs, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    return f"{hrs:02d}:{mins:02d}:{secs:02d}"


def make_sparkline(values: List[float], width: int = 20) -> str:
    """Render a Unicode text sparkline from recent speed samples."""
    if not values:
        return " " * width
    recent = values[-width:]
    max_val = max(recent)
    chars: List[str] = []
    for v in recent:
        if max_val <= 0.0 or v <= 0.0:
            chars.append(SPARK_CHARS[0])
        else:
            # Map nonzero values across levels 1..7 so small traffic rises above baseline.
            idx = 1 + int((v / max_val) * (len(SPARK_CHARS) - 2) + 0.5)
            idx = max(1, min(len(SPARK_CHARS) - 1, idx))
            chars.append(SPARK_CHARS[idx])
    pad = " " * max(0, width - len(chars))
    return pad + "".join(chars)


# ---------------------------------------------------------------------------
# Linux System Readers
# ---------------------------------------------------------------------------

def read_proc_net_dev() -> Dict[str, Dict[str, int]]:
    """
    Parse /proc/net/dev and return per-interface cumulative counters:
    rx_bytes, rx_errs, tx_bytes, tx_errs.
    """
    stats: Dict[str, Dict[str, int]] = {}
    with open(PROC_NET_DEV_PATH, "r", encoding="utf-8") as fh:
        lines = fh.readlines()

    for line in lines[2:]:
        if ":" not in line:
            continue
        iface_part, data_part = line.split(":", 1)
        iface = iface_part.strip()
        fields = data_part.split()
        if len(fields) < 16:
            continue
        stats[iface] = {
            "rx_bytes": int(fields[0]),
            "rx_errs": int(fields[2]),
            "tx_bytes": int(fields[8]),
            "tx_errs": int(fields[10]),
        }
    return stats


def read_operstate(iface: str) -> str:
    """Read /sys/class/net/<iface>/operstate; return 'unknown' if unavailable."""
    path = os.path.join(SYS_CLASS_NET_DIR, iface, "operstate")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            state = fh.read().strip().lower()
            return state if state else "unknown"
    except OSError:
        return "unknown"


def get_ipv4_address(iface: str) -> str:
    """Fetch interface IPv4 address using Linux SIOCGIFADDR ioctl."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifreq = struct.pack("256s", iface[:15].encode("utf-8"))
        res = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, ifreq)
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return "-"
    finally:
        sock.close()


def get_top_programs_by_connections(limit: int = 3) -> Tuple[List[Dict[str, Any]], int, Optional[str]]:
    """
    Run `ss` to find the top programs by established-connection count.
    Returns (top_programs_list, total_established_lines, note_or_error).
    """
    cmd = ["ss", "-H", "-t", "-u", "-p", "state", "established"]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=1.5,
            check=False,
        )
    except FileNotFoundError:
        return [], 0, "`ss` command not found"
    except subprocess.TimeoutExpired:
        return [], 0, "`ss` timed out"
    except OSError as exc:
        return [], 0, str(exc)

    if proc.returncode != 0 and not proc.stdout.strip():
        return [], 0, f"`ss` exited with {proc.returncode}"

    counts: Counter[str] = Counter()
    total_conns = 0
    proc_pattern = re.compile(r'\("([^"]+)",pid=\d+')

    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        total_conns += 1
        # Deduplicate program names per socket line if shared across worker PIDs.
        names = set(proc_pattern.findall(line))
        for name in names:
            counts[name] += 1

    top = [{"program": name, "connections": count} for name, count in counts.most_common(limit)]
    note: Optional[str] = None
    if total_conns > 0 and not top:
        note = "process names hidden (run with sudo for full visibility)"
    return top, total_conns, note


# ---------------------------------------------------------------------------
# Background Internet Connectivity Checker
# ---------------------------------------------------------------------------

class InternetChecker:
    """
    Background thread checking TCP reachability to 8.8.8.8 and 1.1.1.1
    on ports 53 and 443 (1s timeout) every `interval` seconds.
    The main loop reads only the cached result.
    """

    def __init__(self, interval: float = 5.0, timeout: float = 1.0) -> None:
        self.interval = max(1.0, interval)
        self.timeout = timeout
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._internet_ok = False
        self._checked_once = False
        self._last_check_ts: Optional[float] = None
        self._last_target: str = "pending"
        self._thread = threading.Thread(
            target=self._run, name="internet-checker", daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=2.0)

    def get_cached(self) -> Tuple[bool, bool, Optional[float], str]:
        """Return (internet_ok, checked_once, last_check_ts, last_target)."""
        with self._lock:
            return (
                self._internet_ok,
                self._checked_once,
                self._last_check_ts,
                self._last_target,
            )

    def _probe_once(self) -> Tuple[bool, str]:
        for host, port in INTERNET_PROBE_TARGETS:
            if self._stop_event.is_set():
                return False, "stopped"
            sock: Optional[socket.socket] = None
            try:
                sock = socket.create_connection((host, port), timeout=self.timeout)
                return True, f"{host}:{port}"
            except OSError:
                continue
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        return False, "unreachable"

    def _run(self) -> None:
        while not self._stop_event.is_set():
            ok, target = self._probe_once()
            now = time.time()
            with self._lock:
                self._internet_ok = ok
                self._checked_once = True
                self._last_check_ts = now
                self._last_target = target
            self._stop_event.wait(self.interval)


# ---------------------------------------------------------------------------
# Optional Local Web Dashboard (http.server on 127.0.0.1)
# ---------------------------------------------------------------------------

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Network Activity Monitor</title>
  <style>
    :root {
      --bg: #0b0f17;
      --panel: #121826;
      --border: #222c42;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --green: #22c55e;
      --yellow: #f59e0b;
      --red: #ef4444;
      --rx: #38bdf8;
      --tx: #a78bfa;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    .wrap { max-width: 1200px; margin: 0 auto; display: grid; gap: 16px; }
    .header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 14px 18px;
    }
    .title h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
    .title .sub { font-size: 12px; color: var(--muted); margin-top: 3px; }
    .badge {
      padding: 6px 12px; border-radius: 6px; font-weight: 700; font-size: 13px;
      letter-spacing: 0.5px; border: 1px solid transparent;
    }
    .badge.ONLINE { background: rgba(34,197,94,0.14); color: var(--green); border-color: rgba(34,197,94,0.35); }
    .badge.LINKUP { background: rgba(245,158,11,0.14); color: var(--yellow); border-color: rgba(245,158,11,0.35); }
    .badge.OFFLINE { background: rgba(239,68,68,0.14); color: var(--red); border-color: rgba(239,68,68,0.35); }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; }
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 14px 16px;
    }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.6px; }
    .kpi-val { font-size: 22px; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }
    .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .grid-2 { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
    @media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }
    h2 { margin: 0 0 12px 0; font-size: 14px; font-weight: 600; color: #cbd5e1; }
    .legend { display: flex; gap: 16px; font-size: 12px; color: var(--muted); margin-bottom: 8px; }
    .dot { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px; vertical-align: middle; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .state-up { color: var(--green); font-weight: 600; }
    .state-down { color: var(--red); font-weight: 600; }
    .state-unknown { color: var(--yellow); font-weight: 600; }
    .alerts-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-top: 18px; margin-bottom: 12px; }
    .alerts-header h2 { margin: 0; }
    .clear-btn {
      background: rgba(148,163,184,0.12); border: 1px solid var(--border); color: var(--text);
      padding: 4px 10px; border-radius: 6px; font-size: 12px; cursor: pointer;
    }
    .clear-btn:hover:not(:disabled) { background: rgba(148,163,184,0.22); }
    .clear-btn:disabled { opacity: 0.45; cursor: not-allowed; }
    .alerts-list { max-height: 220px; overflow-y: auto; display: grid; gap: 8px; }
    .alert-item {
      background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.35);
      color: #fecaca; padding: 8px 10px; border-radius: 6px; font-size: 12px;
    }
    .alert-ts { color: #f87171; font-weight: 600; margin-right: 8px; }
    .empty { color: var(--muted); font-size: 13px; }
    svg { display: block; width: 100%; height: auto; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div class="title">
        <h1>Network Activity Monitor</h1>
        <div class="sub" id="meta">Connecting...</div>
      </div>
      <div id="statusBadge" class="badge OFFLINE">CHECKING</div>
    </div>

    <div class="kpis">
      <div class="card">
        <div class="kpi-label">Aggregate RX Speed</div>
        <div class="kpi-val" style="color:var(--rx)" id="kpiRxSpeed">0.0 KB/s</div>
        <div class="kpi-sub" id="kpiRxTotal">Session: 0 B</div>
      </div>
      <div class="card">
        <div class="kpi-label">Aggregate TX Speed</div>
        <div class="kpi-val" style="color:var(--tx)" id="kpiTxSpeed">0.0 KB/s</div>
        <div class="kpi-sub" id="kpiTxTotal">Session: 0 B</div>
      </div>
      <div class="card">
        <div class="kpi-label">Combined Session Usage</div>
        <div class="kpi-val" id="kpiTotalUsage">0 B</div>
        <div class="kpi-sub" id="kpiScope">Non-loopback interfaces</div>
      </div>
      <div class="card">
        <div class="kpi-label">Alerts Triggered</div>
        <div class="kpi-val" style="color:var(--red)" id="kpiAlerts">0</div>
        <div class="kpi-sub" id="kpiUptime">Uptime: 00:00:00</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Live Aggregate Throughput (KB/s)</h2>
        <div class="legend">
          <span><span class="dot" style="background:var(--rx)"></span>RX (Download)</span>
          <span><span class="dot" style="background:var(--tx)"></span>TX (Upload)</span>
        </div>
        <svg id="throughputSvg" viewBox="0 0 720 220" preserveAspectRatio="none"></svg>
      </div>

      <div class="card">
        <h2>Top 3 Programs (Established Connections)</h2>
        <div id="topPrograms"></div>
        <div class="alerts-header">
          <h2>Recent Alerts</h2>
          <button type="button" class="clear-btn" id="clearAlertsBtn" onclick="clearAlerts()">Clear alerts</button>
        </div>
        <div class="alerts-list" id="alertsList"></div>
      </div>
    </div>

    <div class="card">
      <h2>Interfaces</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Interface</th>
              <th>State</th>
              <th>IPv4</th>
              <th>RX Speed</th>
              <th>TX Speed</th>
              <th>Session RX</th>
              <th>Session TX</th>
              <th>Errors (RX/TX)</th>
              <th>Recent Total Speed</th>
            </tr>
          </thead>
          <tbody id="ifaceBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    function fmtBytes(b) {
      const units = ['B', 'KB', 'MB', 'GB', 'TB'];
      let v = Math.max(0, Number(b) || 0);
      let i = 0;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${units[i]}`;
    }
    function fmtSpeed(kbps) {
      const v = Math.max(0, Number(kbps) || 0);
      return v >= 1024 ? `${(v / 1024).toFixed(2)} MB/s` : `${v.toFixed(1)} KB/s`;
    }
    function esc(s) {
      return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    function inlineSparkSvg(vals) {
      const w = 130, h = 24;
      if (!vals || vals.length === 0) return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"></svg>`;
      const max = Math.max(...vals, 0);
      const pts = vals.map((v, i) => {
        const x = vals.length === 1 ? w : (i / (vals.length - 1)) * w;
        const y = max <= 0 ? h - 2 : (h - 2) - (v / max) * (h - 4);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      }).join(' ');
      return `<svg style="width:130px;height:24px" viewBox="0 0 ${w} ${h}"><polyline fill="none" stroke="#38bdf8" stroke-width="1.8" points="${pts}" /></svg>`;
    }
    function renderMainChart(history) {
      const svg = document.getElementById('throughputSvg');
      const W = 720, H = 220, padL = 54, padR = 12, padT = 14, padB = 26;
      const plotW = W - padL - padR, plotH = H - padT - padB;
      if (!history || history.length === 0) {
        svg.innerHTML = `<text x="${W/2}" y="${H/2}" fill="#8b9bb4" text-anchor="middle" font-size="13">Waiting for samples...</text>`;
        return;
      }
      const rxVals = history.map(p => p.rx_kbps);
      const txVals = history.map(p => p.tx_kbps);
      const maxVal = Math.max(...rxVals, ...txVals, 1);
      let out = '';
      for (let i = 0; i <= 4; i++) {
        const y = padT + (plotH * i) / 4;
        const label = fmtSpeed(maxVal * (1 - i / 4));
        out += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#222c42" stroke-dasharray="3,3" />`;
        out += `<text x="${padL - 6}" y="${y + 4}" fill="#8b9bb4" font-size="10" text-anchor="end">${esc(label)}</text>`;
      }
      const toPts = arr => arr.map((v, idx) => {
        const x = arr.length === 1 ? padL + plotW : padL + (idx / (arr.length - 1)) * plotW;
        const y = padT + plotH - (v / maxVal) * plotH;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      }).join(' ');
      const rxPts = toPts(rxVals);
      const txPts = toPts(txVals);
      const firstX = history.length === 1 ? padL + plotW : padL;
      const lastX = padL + plotW;
      const baseY = padT + plotH;
      out += `<polygon fill="rgba(56,189,248,0.12)" points="${firstX},${baseY} ${rxPts} ${lastX},${baseY}" />`;
      out += `<polygon fill="rgba(167,139,250,0.10)" points="${firstX},${baseY} ${txPts} ${lastX},${baseY}" />`;
      out += `<polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="${rxPts}" />`;
      out += `<polyline fill="none" stroke="#a78bfa" stroke-width="2.2" points="${txPts}" />`;
      const t0 = history[0].t || '';
      const t1 = history[history.length - 1].t || '';
      out += `<text x="${padL}" y="${H - 6}" fill="#8b9bb4" font-size="10">${esc(t0)}</text>`;
      out += `<text x="${W - padR}" y="${H - 6}" fill="#8b9bb4" font-size="10" text-anchor="end">${esc(t1)}</text>`;
      svg.innerHTML = out;
    }

    async function refresh() {
      try {
        const res = await fetch('/api/state', { cache: 'no-store' });
        if (!res.ok) return;
        const data = await res.json();

        document.getElementById('meta').textContent =
          `Updated ${data.timestamp} | Interval ${data.interval}s | Samples ${data.samples}`;
        const badge = document.getElementById('statusBadge');
        badge.textContent = data.network_status;
        badge.className = 'badge ' + (
          data.network_status === 'ONLINE' ? 'ONLINE' :
          data.network_status === 'OFFLINE' ? 'OFFLINE' : 'LINKUP'
        );

        document.getElementById('kpiRxSpeed').textContent = fmtSpeed(data.totals.rx_kbps);
        document.getElementById('kpiTxSpeed').textContent = fmtSpeed(data.totals.tx_kbps);
        document.getElementById('kpiRxTotal').textContent = `Session: ${fmtBytes(data.totals.session_rx_bytes)}`;
        document.getElementById('kpiTxTotal').textContent = `Session: ${fmtBytes(data.totals.session_tx_bytes)}`;
        document.getElementById('kpiTotalUsage').textContent =
          fmtBytes(data.totals.session_rx_bytes + data.totals.session_tx_bytes);
        document.getElementById('kpiScope').textContent =
          data.include_lo ? 'All interfaces (including lo)' : 'Non-loopback interfaces';
        document.getElementById('kpiAlerts').textContent = data.totals.total_alerts;
        document.getElementById('kpiUptime').textContent = `Uptime: ${data.uptime}`;

        renderMainChart(data.history);

        const tbody = document.getElementById('ifaceBody');
        tbody.innerHTML = data.interfaces.map(iface => {
          const stCls = iface.state === 'up' ? 'state-up' : (iface.state === 'down' ? 'state-down' : 'state-unknown');
          return `<tr>
            <td class="mono"><strong>${esc(iface.name)}</strong></td>
            <td class="${stCls}">${esc(iface.state)}</td>
            <td class="mono">${esc(iface.ipv4)}</td>
            <td style="color:var(--rx)">${esc(fmtSpeed(iface.rx_kbps))}</td>
            <td style="color:var(--tx)">${esc(fmtSpeed(iface.tx_kbps))}</td>
            <td>${esc(fmtBytes(iface.session_rx_bytes))}</td>
            <td>${esc(fmtBytes(iface.session_tx_bytes))}</td>
            <td>${iface.rx_errs} / ${iface.tx_errs}</td>
            <td>${inlineSparkSvg(iface.history)}</td>
          </tr>`;
        }).join('');

        const progEl = document.getElementById('topPrograms');
        if (data.top_programs && data.top_programs.length > 0) {
          progEl.innerHTML = `<table><thead><tr><th>Program</th><th style="text-align:right">Connections</th></tr></thead><tbody>` +
            data.top_programs.map(p => `<tr><td class="mono">${esc(p.program)}</td><td style="text-align:right"><strong>${p.connections}</strong></td></tr>`).join('') +
            `</tbody></table>`;
        } else {
          progEl.innerHTML = `<div class="empty">${esc(data.top_programs_note || 'No established connections visible.')}</div>`;
        }

        const alertsEl = document.getElementById('alertsList');
        const clearBtn = document.getElementById('clearAlertsBtn');
        const hasAlerts = (data.recent_alerts && data.recent_alerts.length > 0) || (data.totals && data.totals.total_alerts > 0);
        if (clearBtn) clearBtn.disabled = !hasAlerts;
        if (data.recent_alerts && data.recent_alerts.length > 0) {
          alertsEl.innerHTML = data.recent_alerts.slice(0, 5).map(a =>
            `<div class="alert-item"><span class="alert-ts">[${esc(a.timestamp)}]</span>${esc(a.message)}</div>`
          ).join('');
        } else {
          alertsEl.innerHTML = `<div class="empty">No alerts triggered.</div>`;
        }
      } catch (e) {
        // Retry cleanly on next poll tick
      }
    }

    async function clearAlerts() {
      try {
        const res = await fetch('/api/alerts/clear', { method: 'POST' });
        if (res.ok) {
          await refresh();
        }
      } catch (e) {
        // Ignore transient network errors
      }
    }

    refresh();
    setInterval(refresh, 1000);
  </script>
</body>
</html>
"""


def start_web_server(
    port: int,
    state_lock: threading.Lock,
    shared_state: Dict[str, Any],
    alerts: Optional["AlertManager"] = None,
) -> ThreadingHTTPServer:
    """Start local HTTP dashboard server bound strictly to 127.0.0.1."""

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress noisy HTTP access logs so terminal UI stays clean.
            return

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/state":
                with state_lock:
                    payload = json.dumps(shared_state).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if path == "/" or path == "/index.html":
                body = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_error(404, "Not Found")

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/alerts/clear":
                if alerts is not None:
                    alerts.clear()
                    total_count, recent_list = alerts.snapshot()
                else:
                    total_count, recent_list = 0, []
                with state_lock:
                    totals = shared_state.get("totals")
                    if isinstance(totals, dict):
                        totals["total_alerts"] = total_count
                    shared_state["recent_alerts"] = recent_list
                payload = json.dumps(
                    {
                        "ok": True,
                        "total_alerts": total_count,
                        "recent_alerts": recent_list,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            self.send_error(404, "Not Found")

    server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="web-dashboard", daemon=True)
    thread.start()
    return server


# ---------------------------------------------------------------------------
# Alert Manager
# ---------------------------------------------------------------------------

class AlertManager:
    """
    Evaluates alert rules with per-(interface, alert_type) cooldown and hysteresis
    (does not repeat until the monitored value returns at or below its limit),
    logs to events.log, and keeps at most the last 5 alerts with newest first.
    """

    def __init__(
        self,
        events_log_path: str,
        cooldown: float,
        bell: bool,
    ) -> None:
        self.events_log_path = events_log_path
        self.cooldown = max(0.0, cooldown)
        self.bell = bell
        self._lock = threading.Lock()
        self.last_fired: Dict[Tuple[str, str], float] = {}
        self.latched: Dict[Tuple[str, str], bool] = {}
        self.recent_alerts: deque[Dict[str, str]] = deque(maxlen=5)
        self.total_alerts = 0
        self._log_file = open(events_log_path, "a", encoding="utf-8")

    def close(self) -> None:
        with self._lock:
            try:
                self._log_file.flush()
                self._log_file.close()
            except OSError:
                pass

    def clear(self) -> None:
        """Reset recent alerts list and total alert counter."""
        with self._lock:
            self.recent_alerts.clear()
            self.total_alerts = 0

    def snapshot(self) -> Tuple[int, List[Dict[str, str]]]:
        """Return a thread-safe (total_alerts, recent_alerts) snapshot."""
        with self._lock:
            return self.total_alerts, list(self.recent_alerts)

    def _emit_locked(
        self,
        cooldown_key: Tuple[str, str],
        kind: str,
        message: str,
        now_mono: float,
        ts_str: str,
    ) -> Dict[str, str]:
        self.last_fired[cooldown_key] = now_mono
        self.total_alerts += 1
        entry = {"timestamp": ts_str, "kind": kind, "message": message}
        self.recent_alerts.appendleft(entry)

        self._log_file.write(f"{ts_str} [{kind}] {message}\n")
        self._log_file.flush()

        if self.bell:
            sys.stdout.write("\a")
            sys.stdout.flush()
        return entry

    def trigger(
        self,
        key: str,
        kind: str,
        message: str,
        now_mono: float,
        ts_str: str,
        bypass_cooldown: bool = False,
        interface: Optional[str] = None,
    ) -> Optional[Dict[str, str]]:
        """
        Fire an event alert subject to per-(interface, kind) cooldown.
        """
        scope = interface if interface is not None else key
        cooldown_key = (scope, kind)
        with self._lock:
            if not bypass_cooldown:
                prev = self.last_fired.get(cooldown_key)
                if prev is not None and (now_mono - prev) < self.cooldown:
                    return None
            return self._emit_locked(cooldown_key, kind, message, now_mono, ts_str)

    def check_threshold(
        self,
        interface: str,
        kind: str,
        value: float,
        limit: float,
        message: str,
        now_mono: float,
        ts_str: str,
        disable_when_zero: bool = True,
    ) -> Optional[Dict[str, str]]:
        """
        Evaluate a threshold alert for (interface, kind):
        - If disabled (when disable_when_zero and limit <= 0) or value <= limit:
          clears latched state and does not alert.
        - If value > limit:
          - Does not repeat if value has not gone back at/below limit since last alert.
          - Respects cooldown independently for each (interface, kind).
        """
        cooldown_key = (interface, kind)
        with self._lock:
            if (disable_when_zero and limit <= 0) or value <= limit:
                self.latched[cooldown_key] = False
                return None

            if self.latched.get(cooldown_key, False):
                return None

            prev = self.last_fired.get(cooldown_key)
            if prev is not None and (now_mono - prev) < self.cooldown:
                return None

            self.latched[cooldown_key] = True
            return self._emit_locked(cooldown_key, kind, message, now_mono, ts_str)


# ---------------------------------------------------------------------------
# Core Monitor Logic
# ---------------------------------------------------------------------------

def determine_link_up(iface_states: Dict[str, str], iface_ips: Dict[str, str]) -> bool:
    """
    Determine whether at least one non-loopback interface has link UP.
    Uses /sys/class/net/<iface>/operstate; if operstate is 'unknown'
    (common for TUN/virtual interfaces or restricted containers), checks IPv4.
    """
    for iface, state in iface_states.items():
        if iface == "lo":
            continue
        if state == "up":
            return True
        if state == "unknown" and iface_ips.get(iface, "-") != "-":
            return True
    return False


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Linux Network Activity Monitor (Python 3 standard library only)."
    )
    parser.add_argument(
        "-i", "--interval",
        type=float,
        default=1.0,
        help="Sampling interval in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--check-interval",
        type=float,
        default=5.0,
        help="Background internet check interval in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--rx-limit",
        type=float,
        default=10240.0,
        help="Alert if aggregate RX speed exceeds this KB/s limit; 0 disables (default: 10240).",
    )
    parser.add_argument(
        "--tx-limit",
        type=float,
        default=5120.0,
        help="Alert if aggregate TX speed exceeds this KB/s limit; 0 disables (default: 5120).",
    )
    parser.add_argument(
        "--usage-limit",
        type=float,
        default=500.0,
        help="Alert if session total RX+TX usage exceeds this MB limit; 0 disables (default: 500).",
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=30.0,
        help="Cooldown in seconds between repeated alerts of the same type (default: 30).",
    )
    parser.add_argument(
        "--bell",
        action="store_true",
        help="Emit terminal bell (\\a) when an alert fires.",
    )
    parser.add_argument(
        "--web",
        type=int,
        default=None,
        metavar="PORT",
        help="Serve live web dashboard on 127.0.0.1:PORT.",
    )
    parser.add_argument(
        "--csv",
        default="samples.csv",
        help="Output CSV path for recorded samples (default: samples.csv).",
    )
    parser.add_argument(
        "--append",
        action="store_true",
        help="Append to existing CSV file instead of overwriting it.",
    )
    parser.add_argument(
        "--events-log",
        default="events.log",
        help="Alert log file path (default: events.log).",
    )
    parser.add_argument(
        "--include-lo",
        action="store_true",
        help="Include loopback (lo) in aggregate speed/usage totals and alerts.",
    )
    parser.add_argument(
        "--no-clear",
        action="store_true",
        help="Do not clear terminal between updates (useful when piping or scrolling).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )
    parser.add_argument(
        "--spark-width",
        type=int,
        default=20,
        help="Character width of per-interface sparklines (default: 20).",
    )
    return parser


def render_terminal_ui(
    ts_str: str,
    elapsed_s: float,
    status: str,
    internet_target: str,
    iface_rows: List[Dict[str, Any]],
    agg_rx_kbps: float,
    agg_tx_kbps: float,
    agg_session_rx: int,
    agg_session_tx: int,
    top_programs: List[Dict[str, Any]],
    top_note: Optional[str],
    recent_alerts: List[Dict[str, str]],
    total_alerts: int,
    args: argparse.Namespace,
    use_color: bool,
) -> str:
    lines: List[str] = []

    if status == "ONLINE":
        status_fmt = colorize(f" {status} ", Ansi.GREEN + Ansi.BOLD, use_color)
    elif status == "OFFLINE":
        status_fmt = colorize(f" {status} ", Ansi.BOLD_RED, use_color)
    else:
        status_fmt = colorize(f" {status} ", Ansi.YELLOW + Ansi.BOLD, use_color)

    lines.append(
        colorize("Network Activity Monitor", Ansi.BOLD + Ansi.CYAN, use_color)
        + f"  |  {ts_str}  |  Uptime: {format_duration(elapsed_s)}"
    )
    web_info = f"  |  Web: http://127.0.0.1:{args.web}" if args.web else ""
    lines.append(
        f"Status: [{status_fmt}] (probe: {internet_target})  |  Interval: {args.interval}s{web_info}"
    )
    lines.append(
        f"Aggregate ({'all' if args.include_lo else 'non-lo'}): "
        f"RX {format_speed_kbps(agg_rx_kbps)}  |  TX {format_speed_kbps(agg_tx_kbps)}  |  "
        f"Session RX {format_bytes(agg_session_rx)} / TX {format_bytes(agg_session_tx)}  |  "
        f"Alerts: {total_alerts}"
    )
    lines.append("-" * 112)
    header = (
        f"{'IFACE':<12} {'STATE':<9} {'IPv4':<16} {'RX SPEED':>11} {'TX SPEED':>11} "
        f"{'SESS RX':>11} {'SESS TX':>11} {'ERR(R/T)':>10}  {'RECENT SPEED'}"
    )
    lines.append(colorize(header, Ansi.BOLD, use_color))

    for row in iface_rows:
        st = row["state"]
        if st == "up":
            st_str = colorize(f"{st:<9}", Ansi.GREEN, use_color)
        elif st == "down":
            st_str = colorize(f"{st:<9}", Ansi.RED, use_color)
        else:
            st_str = colorize(f"{st:<9}", Ansi.YELLOW, use_color)

        errs_str = f"{row['rx_errs']}/{row['tx_errs']}"
        if row["new_errs"] > 0:
            errs_disp = colorize(f"{errs_str:>10}", Ansi.BOLD_RED, use_color)
        else:
            errs_disp = f"{errs_str:>10}"

        lines.append(
            f"{row['name']:<12} {st_str} {row['ipv4']:<16} "
            f"{format_speed_kbps(row['rx_kbps']):>11} {format_speed_kbps(row['tx_kbps']):>11} "
            f"{format_bytes(row['session_rx_bytes']):>11} {format_bytes(row['session_tx_bytes']):>11} "
            f"{errs_disp}  {row['sparkline']}"
        )

    lines.append("-" * 112)
    lines.append(colorize("Top 3 Programs (Connections, not bandwidth):", Ansi.BOLD, use_color))
    if top_programs:
        for idx, item in enumerate(top_programs, start=1):
            lines.append(
                f"  {idx}. {item['program']:<24} {item['connections']} established connections"
            )
    else:
        msg = top_note if top_note else "No established connections found."
        lines.append(f"  ({msg})")

    lines.append("-" * 112)
    lines.append(colorize(f"Recent Alerts (logged to {args.events_log}):", Ansi.BOLD, use_color))
    if recent_alerts:
        for alert in recent_alerts[:5]:
            alert_line = f"  [{alert['timestamp']}] {alert['message']}"
            lines.append(colorize(alert_line, Ansi.BOLD_RED, use_color))
    else:
        lines.append("  None")

    lines.append("")
    lines.append(colorize("Press Ctrl+C to stop and view session summary.", Ansi.DIM, use_color))
    return "\n".join(lines)


def main() -> int:
    args = build_arg_parser().parse_args()
    if args.interval <= 0:
        print("Error: --interval must be > 0.", file=sys.stderr)
        return 2
    if args.web is not None and not (1 <= args.web <= 65535):
        print("Error: --web port must be between 1 and 65535.", file=sys.stderr)
        return 2

    use_color = (not args.no_color) and sys.stdout.isatty()
    stop_event = threading.Event()

    def handle_signal(signum: int, frame: Any) -> None:  # noqa: ARG001
        stop_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    # Verify /proc/net/dev is readable before starting threads
    try:
        prev_counters = read_proc_net_dev()
    except OSError as exc:
        print(f"Error reading {PROC_NET_DEV_PATH}: {exc}", file=sys.stderr)
        return 1

    # Open CSV output file
    csv_exists_nonempty = (
        args.append
        and os.path.exists(args.csv)
        and os.path.getsize(args.csv) > 0
    )
    csv_mode = "a" if args.append else "w"
    csv_file = open(args.csv, csv_mode, newline="", encoding="utf-8")
    csv_writer = csv.writer(csv_file)
    if not csv_exists_nonempty:
        csv_writer.writerow(CSV_HEADERS)
        csv_file.flush()

    alerts = AlertManager(
        events_log_path=args.events_log,
        cooldown=args.cooldown,
        bell=args.bell,
    )

    checker = InternetChecker(interval=args.check_interval, timeout=1.0)
    checker.start()

    # Shared state for optional web dashboard
    state_lock = threading.Lock()
    shared_state: Dict[str, Any] = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "uptime": "00:00:00",
        "interval": args.interval,
        "samples": 0,
        "include_lo": args.include_lo,
        "network_status": "OFFLINE",
        "totals": {
            "rx_kbps": 0.0,
            "tx_kbps": 0.0,
            "session_rx_bytes": 0,
            "session_tx_bytes": 0,
            "total_alerts": 0,
        },
        "interfaces": [],
        "history": [],
        "top_programs": [],
        "top_programs_note": None,
        "recent_alerts": [],
    }

    web_server: Optional[ThreadingHTTPServer] = None
    if args.web is not None:
        try:
            web_server = start_web_server(args.web, state_lock, shared_state, alerts=alerts)
        except OSError as exc:
            print(f"Error starting web server on 127.0.0.1:{args.web}: {exc}", file=sys.stderr)
            checker.stop()
            alerts.close()
            csv_file.close()
            return 1

    # Session tracking structures
    session_start_mono = time.monotonic()
    prev_sample_mono = session_start_mono
    session_rx_by_iface: Dict[str, int] = {iface: 0 for iface in prev_counters}
    session_tx_by_iface: Dict[str, int] = {iface: 0 for iface in prev_counters}
    total_errs_by_iface: Dict[str, Tuple[int, int]] = {
        iface: (c["rx_errs"], c["tx_errs"]) for iface, c in prev_counters.items()
    }
    spark_history: Dict[str, deque[float]] = {
        iface: deque(maxlen=max(5, args.spark_width)) for iface in prev_counters
    }
    web_history: deque[Dict[str, Any]] = deque(maxlen=90)

    sample_count = 0
    peak_rx_kbps = 0.0
    peak_tx_kbps = 0.0
    sum_rx_kbps = 0.0
    sum_tx_kbps = 0.0
    prev_status: Optional[str] = None
    final_status = "UNKNOWN"
    counter_resets = 0

    try:
        while not stop_event.is_set():
            # Wait for the sampling interval (interruptible immediately on Ctrl+C)
            if stop_event.wait(args.interval):
                break

            now_mono = time.monotonic()
            dt = max(1e-6, now_mono - prev_sample_mono)
            prev_sample_mono = now_mono
            elapsed_s = now_mono - session_start_mono
            ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ts_short = ts_str.split(" ", 1)[1]

            curr_counters = read_proc_net_dev()
            iface_states: Dict[str, str] = {}
            iface_ips: Dict[str, str] = {}
            for iface in curr_counters:
                iface_states[iface] = read_operstate(iface)
                iface_ips[iface] = get_ipv4_address(iface)

            # Read cached background internet check (never blocks main loop)
            internet_ok, checked_once, _, internet_target = checker.get_cached()
            link_up = determine_link_up(iface_states, iface_ips)
            if not link_up:
                status = "OFFLINE"
            elif internet_ok:
                status = "ONLINE"
            else:
                status = "LINK UP / NO INTERNET"
            final_status = status

            new_alerts_this_tick: List[Dict[str, str]] = []

            # Alert on network status transitions once initial probe baseline exists
            if checked_once:
                if prev_status is None:
                    prev_status = status
                elif status != prev_status:
                    a = alerts.trigger(
                        key="status_change",
                        kind="STATUS",
                        message=f"Network status changed: {prev_status} -> {status}",
                        now_mono=now_mono,
                        ts_str=ts_str,
                        bypass_cooldown=True,
                        interface="system",
                    )
                    if a:
                        new_alerts_this_tick.append(a)
                    prev_status = status

            agg_rx_kbps = 0.0
            agg_tx_kbps = 0.0
            agg_session_rx = 0
            agg_session_tx = 0
            iface_rows: List[Dict[str, Any]] = []

            for iface in sorted(curr_counters.keys()):
                c = curr_counters[iface]
                if iface not in prev_counters:
                    # Interface appeared mid-session; establish baseline with zero delta
                    prev_counters[iface] = c
                    session_rx_by_iface.setdefault(iface, 0)
                    session_tx_by_iface.setdefault(iface, 0)
                    spark_history.setdefault(iface, deque(maxlen=max(5, args.spark_width)))

                p = prev_counters[iface]

                # Handle counter resets / wraps safely without negative deltas
                if c["rx_bytes"] < p["rx_bytes"]:
                    rx_delta = c["rx_bytes"]
                    counter_resets += 1
                else:
                    rx_delta = c["rx_bytes"] - p["rx_bytes"]

                if c["tx_bytes"] < p["tx_bytes"]:
                    tx_delta = c["tx_bytes"]
                    counter_resets += 1
                else:
                    tx_delta = c["tx_bytes"] - p["tx_bytes"]

                rx_err_delta = c["rx_errs"] if c["rx_errs"] < p["rx_errs"] else (c["rx_errs"] - p["rx_errs"])
                tx_err_delta = c["tx_errs"] if c["tx_errs"] < p["tx_errs"] else (c["tx_errs"] - p["tx_errs"])
                new_errs = rx_err_delta + tx_err_delta

                prev_counters[iface] = c
                session_rx_by_iface[iface] = session_rx_by_iface.get(iface, 0) + rx_delta
                session_tx_by_iface[iface] = session_tx_by_iface.get(iface, 0) + tx_delta
                total_errs_by_iface[iface] = (c["rx_errs"], c["tx_errs"])

                rx_kbps = (rx_delta / dt) / 1024.0
                tx_kbps = (tx_delta / dt) / 1024.0
                total_kbps = rx_kbps + tx_kbps

                spark_history[iface].append(total_kbps)
                spark = make_sparkline(list(spark_history[iface]), width=args.spark_width)

                err_alert = alerts.check_threshold(
                    interface=iface,
                    kind="ERROR",
                    value=float(new_errs),
                    limit=0.0,
                    message=f"New packet errors on {iface}: +{new_errs} (RX err={c['rx_errs']}, TX err={c['tx_errs']})",
                    now_mono=now_mono,
                    ts_str=ts_str,
                    disable_when_zero=False,
                )
                if err_alert:
                    new_alerts_this_tick.append(err_alert)

                include_in_agg = args.include_lo or (iface != "lo")
                if include_in_agg:
                    agg_rx_kbps += rx_kbps
                    agg_tx_kbps += tx_kbps
                    agg_session_rx += session_rx_by_iface[iface]
                    agg_session_tx += session_tx_by_iface[iface]

                iface_rows.append(
                    {
                        "name": iface,
                        "state": iface_states[iface],
                        "ipv4": iface_ips[iface],
                        "rx_kbps": rx_kbps,
                        "tx_kbps": tx_kbps,
                        "total_kbps": total_kbps,
                        "rx_bytes_delta": rx_delta,
                        "tx_bytes_delta": tx_delta,
                        "session_rx_bytes": session_rx_by_iface[iface],
                        "session_tx_bytes": session_tx_by_iface[iface],
                        "rx_errs": c["rx_errs"],
                        "tx_errs": c["tx_errs"],
                        "new_errs": new_errs,
                        "sparkline": spark,
                        "history": list(spark_history[iface]),
                    }
                )

            sample_count += 1
            peak_rx_kbps = max(peak_rx_kbps, agg_rx_kbps)
            peak_tx_kbps = max(peak_tx_kbps, agg_tx_kbps)
            sum_rx_kbps += agg_rx_kbps
            sum_tx_kbps += agg_tx_kbps

            # Threshold alerts (aggregate non-loopback unless --include-lo)
            a_rx = alerts.check_threshold(
                interface="aggregate",
                kind="RX_SPEED",
                value=agg_rx_kbps,
                limit=args.rx_limit,
                message=f"RX speed {agg_rx_kbps:.1f} KB/s exceeded limit {args.rx_limit:.1f} KB/s",
                now_mono=now_mono,
                ts_str=ts_str,
            )
            if a_rx:
                new_alerts_this_tick.append(a_rx)

            a_tx = alerts.check_threshold(
                interface="aggregate",
                kind="TX_SPEED",
                value=agg_tx_kbps,
                limit=args.tx_limit,
                message=f"TX speed {agg_tx_kbps:.1f} KB/s exceeded limit {args.tx_limit:.1f} KB/s",
                now_mono=now_mono,
                ts_str=ts_str,
            )
            if a_tx:
                new_alerts_this_tick.append(a_tx)

            total_usage_mb = (agg_session_rx + agg_session_tx) / (1024.0 * 1024.0)
            a_usage = alerts.check_threshold(
                interface="aggregate",
                kind="USAGE",
                value=total_usage_mb,
                limit=args.usage_limit,
                message=f"Session usage {total_usage_mb:.2f} MB exceeded limit {args.usage_limit:.2f} MB",
                now_mono=now_mono,
                ts_str=ts_str,
            )
            if a_usage:
                new_alerts_this_tick.append(a_usage)

            # Write every interface sample to samples.csv.
            # Store alerts_triggered on row 0 of the tick so summing column equals total alerts.
            for idx, row in enumerate(iface_rows):
                csv_writer.writerow(
                    [
                        ts_str,
                        f"{elapsed_s:.2f}",
                        status,
                        row["name"],
                        row["state"],
                        row["ipv4"],
                        f"{row['rx_kbps']:.3f}",
                        f"{row['tx_kbps']:.3f}",
                        row["rx_bytes_delta"],
                        row["tx_bytes_delta"],
                        row["session_rx_bytes"],
                        row["session_tx_bytes"],
                        row["rx_errs"],
                        row["tx_errs"],
                        row["new_errs"],
                        len(new_alerts_this_tick) if idx == 0 else 0,
                    ]
                )
            csv_file.flush()

            top_programs, _, top_note = get_top_programs_by_connections(limit=3)

            web_history.append(
                {
                    "t": ts_short,
                    "rx_kbps": round(agg_rx_kbps, 2),
                    "tx_kbps": round(agg_tx_kbps, 2),
                }
            )

            total_alerts_count, recent_alerts_list = alerts.snapshot()

            with state_lock:
                shared_state.update(
                    {
                        "timestamp": ts_str,
                        "uptime": format_duration(elapsed_s),
                        "interval": args.interval,
                        "samples": sample_count,
                        "include_lo": args.include_lo,
                        "network_status": status,
                        "totals": {
                            "rx_kbps": round(agg_rx_kbps, 2),
                            "tx_kbps": round(agg_tx_kbps, 2),
                            "session_rx_bytes": agg_session_rx,
                            "session_tx_bytes": agg_session_tx,
                            "total_alerts": total_alerts_count,
                        },
                        "interfaces": [
                            {
                                "name": r["name"],
                                "state": r["state"],
                                "ipv4": r["ipv4"],
                                "rx_kbps": round(r["rx_kbps"], 2),
                                "tx_kbps": round(r["tx_kbps"], 2),
                                "session_rx_bytes": r["session_rx_bytes"],
                                "session_tx_bytes": r["session_tx_bytes"],
                                "rx_errs": r["rx_errs"],
                                "tx_errs": r["tx_errs"],
                                "history": [round(v, 2) for v in r["history"]],
                            }
                            for r in iface_rows
                        ],
                        "history": list(web_history),
                        "top_programs": top_programs,
                        "top_programs_note": top_note,
                        "recent_alerts": recent_alerts_list,
                    }
                )

            ui = render_terminal_ui(
                ts_str=ts_str,
                elapsed_s=elapsed_s,
                status=status,
                internet_target=internet_target,
                iface_rows=iface_rows,
                agg_rx_kbps=agg_rx_kbps,
                agg_tx_kbps=agg_tx_kbps,
                agg_session_rx=agg_session_rx,
                agg_session_tx=agg_session_tx,
                top_programs=top_programs,
                top_note=top_note,
                recent_alerts=recent_alerts_list,
                total_alerts=total_alerts_count,
                args=args,
                use_color=use_color,
            )
            if not args.no_clear and sys.stdout.isatty():
                sys.stdout.write("\033[2J\033[H" + ui + "\n")
            else:
                sys.stdout.write(ui + "\n\n")
            sys.stdout.flush()

    except KeyboardInterrupt:
        pass
    finally:
        checker.stop()
        if web_server is not None:
            web_server.shutdown()
            web_server.server_close()
        alerts.close()
        csv_file.flush()
        csv_file.close()

    # Print Session Summary on exit
    total_elapsed = time.monotonic() - session_start_mono
    avg_rx_kbps = (sum_rx_kbps / sample_count) if sample_count > 0 else 0.0
    avg_tx_kbps = (sum_tx_kbps / sample_count) if sample_count > 0 else 0.0

    agg_total_rx = sum(
        v for k, v in session_rx_by_iface.items() if args.include_lo or k != "lo"
    )
    agg_total_tx = sum(
        v for k, v in session_tx_by_iface.items() if args.include_lo or k != "lo"
    )

    print("\n" + "=" * 72)
    print(colorize("Network Monitor Session Summary", Ansi.BOLD + Ansi.CYAN, use_color))
    print("=" * 72)
    print(f"Duration        : {format_duration(total_elapsed)} ({sample_count} samples)")
    print(f"Final Status    : {final_status}")
    print(f"Total RX / TX   : {format_bytes(agg_total_rx)} / {format_bytes(agg_total_tx)} "
          f"(Combined: {format_bytes(agg_total_rx + agg_total_tx)})")
    print(f"Avg Speed RX/TX : {format_speed_kbps(avg_rx_kbps)} / {format_speed_kbps(avg_tx_kbps)}")
    print(f"Peak Speed RX/TX: {format_speed_kbps(peak_rx_kbps)} / {format_speed_kbps(peak_tx_kbps)}")
    print(f"Alerts Fired    : {alerts.total_alerts} (logged to {args.events_log})")
    print(f"Counter Resets  : {counter_resets}")
    print(f"Samples Saved   : {args.csv}")
    print("-" * 72)
    print(f"{'IFACE':<12} {'SESSION RX':>14} {'SESSION TX':>14} {'FINAL ERR(R/T)':>16}")
    for iface in sorted(session_rx_by_iface.keys()):
        rx_e, tx_e = total_errs_by_iface.get(iface, (0, 0))
        print(
            f"{iface:<12} {format_bytes(session_rx_by_iface[iface]):>14} "
            f"{format_bytes(session_tx_by_iface[iface]):>14} {f'{rx_e}/{tx_e}':>16}"
        )
    print("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())
