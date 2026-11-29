#!/usr/bin/env python3
"""
netmon_report.py — HTML & SVG Report Generator for netmon.py (Standard Library Only)

Reads samples.csv produced by netmon.py and generates a self-contained report.html
with inline SVG graphs, average/peak speeds, traffic totals, per-interface breakdown,
and alert counts. Gracefully handles empty, single-row, or zero-traffic logs.
"""

from __future__ import annotations

import argparse
import csv
import html
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple


# ---------------------------------------------------------------------------
# Safe Parsing & Formatting Helpers
# ---------------------------------------------------------------------------

def safe_float(val: Any, default: float = 0.0) -> float:
    try:
        out = float(val)
        return out if out == out else default  # Guard against NaN
    except (TypeError, ValueError):
        return default


def safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def format_bytes(num_bytes: float) -> str:
    val = float(max(0.0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def format_speed_kbps(kbps: float) -> str:
    val = max(0.0, kbps)
    if val >= 1024.0:
        return f"{val / 1024.0:.2f} MB/s"
    return f"{val:.2f} KB/s"


def format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    hrs, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    return f"{hrs:02d}:{mins:02d}:{secs:02d}"


# ---------------------------------------------------------------------------
# CSV Aggregation
# ---------------------------------------------------------------------------

def load_and_summarize(csv_path: str, include_lo: bool) -> Dict[str, Any]:
    """Read samples.csv and compute session & per-interface metrics safely."""
    timeline_order: List[str] = []
    tick_rows: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    all_ifaces: set[str] = set()

    if os.path.exists(csv_path) and os.path.getsize(csv_path) > 0:
        with open(csv_path, "r", newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                if not row:
                    continue
                ts = (row.get("timestamp") or "").strip()
                iface = (row.get("interface") or "").strip()
                if not ts or not iface:
                    continue
                all_ifaces.add(iface)
                if ts not in tick_rows:
                    timeline_order.append(ts)
                tick_rows[ts].append(row)

    # If only loopback exists in the CSV, include it so aggregate charts still render.
    has_non_lo = any(i != "lo" for i in all_ifaces)
    effective_include_lo = include_lo or (not has_non_lo)

    timeline: List[Dict[str, Any]] = []
    total_alerts = 0
    status_counts: Dict[str, int] = defaultdict(int)

    iface_acc: Dict[str, Dict[str, Any]] = {}

    for ts in timeline_order:
        rows = tick_rows[ts]
        tick_rx_kbps = 0.0
        tick_tx_kbps = 0.0
        tick_alerts = 0
        tick_status = (rows[0].get("status") or "UNKNOWN").strip()
        tick_elapsed = safe_float(rows[0].get("elapsed_s"), 0.0)

        for r in rows:
            iface = (r.get("interface") or "").strip()
            rx_kbps = max(0.0, safe_float(r.get("rx_kbps"), 0.0))
            tx_kbps = max(0.0, safe_float(r.get("tx_kbps"), 0.0))
            rx_delta = max(0, safe_int(r.get("rx_bytes_delta"), 0))
            tx_delta = max(0, safe_int(r.get("tx_bytes_delta"), 0))
            rx_errs = max(0, safe_int(r.get("rx_errs"), 0))
            tx_errs = max(0, safe_int(r.get("tx_errs"), 0))
            new_errs = max(0, safe_int(r.get("new_errs"), 0))
            tick_alerts += max(0, safe_int(r.get("alerts_triggered"), 0))

            if effective_include_lo or iface != "lo":
                tick_rx_kbps += rx_kbps
                tick_tx_kbps += tx_kbps

            acc = iface_acc.setdefault(
                iface,
                {
                    "name": iface,
                    "last_state": "unknown",
                    "last_ipv4": "-",
                    "samples": 0,
                    "sum_rx_kbps": 0.0,
                    "sum_tx_kbps": 0.0,
                    "peak_rx_kbps": 0.0,
                    "peak_tx_kbps": 0.0,
                    "total_rx_bytes": 0,
                    "total_tx_bytes": 0,
                    "new_errs_sum": 0,
                    "last_rx_errs": 0,
                    "last_tx_errs": 0,
                },
            )
            acc["last_state"] = (r.get("state") or "unknown").strip()
            acc["last_ipv4"] = (r.get("ipv4") or "-").strip()
            acc["samples"] += 1
            acc["sum_rx_kbps"] += rx_kbps
            acc["sum_tx_kbps"] += tx_kbps
            acc["peak_rx_kbps"] = max(acc["peak_rx_kbps"], rx_kbps)
            acc["peak_tx_kbps"] = max(acc["peak_tx_kbps"], tx_kbps)
            acc["total_rx_bytes"] += rx_delta
            acc["total_tx_bytes"] += tx_delta
            acc["new_errs_sum"] += new_errs
            acc["last_rx_errs"] = rx_errs
            acc["last_tx_errs"] = tx_errs

        total_alerts += tick_alerts
        status_counts[tick_status] += 1
        timeline.append(
            {
                "timestamp": ts,
                "elapsed_s": tick_elapsed,
                "status": tick_status,
                "rx_kbps": tick_rx_kbps,
                "tx_kbps": tick_tx_kbps,
                "alerts": tick_alerts,
            }
        )

    n_ticks = len(timeline)
    avg_rx_kbps = sum(p["rx_kbps"] for p in timeline) / n_ticks if n_ticks else 0.0
    avg_tx_kbps = sum(p["tx_kbps"] for p in timeline) / n_ticks if n_ticks else 0.0
    peak_rx_kbps = max((p["rx_kbps"] for p in timeline), default=0.0)
    peak_tx_kbps = max((p["tx_kbps"] for p in timeline), default=0.0)

    agg_total_rx = sum(
        v["total_rx_bytes"]
        for k, v in iface_acc.items()
        if effective_include_lo or k != "lo"
    )
    agg_total_tx = sum(
        v["total_tx_bytes"]
        for k, v in iface_acc.items()
        if effective_include_lo or k != "lo"
    )

    iface_list: List[Dict[str, Any]] = []
    for iface in sorted(iface_acc.keys()):
        a = iface_acc[iface]
        cnt = max(1, a["samples"])
        iface_list.append(
            {
                "name": a["name"],
                "last_state": a["last_state"],
                "last_ipv4": a["last_ipv4"],
                "avg_rx_kbps": a["sum_rx_kbps"] / cnt,
                "avg_tx_kbps": a["sum_tx_kbps"] / cnt,
                "peak_rx_kbps": a["peak_rx_kbps"],
                "peak_tx_kbps": a["peak_tx_kbps"],
                "total_rx_bytes": a["total_rx_bytes"],
                "total_tx_bytes": a["total_tx_bytes"],
                "new_errs_sum": a["new_errs_sum"],
                "last_rx_errs": a["last_rx_errs"],
                "last_tx_errs": a["last_tx_errs"],
            }
        )

    duration_s = timeline[-1]["elapsed_s"] if n_ticks else 0.0
    start_ts = timeline[0]["timestamp"] if n_ticks else "—"
    end_ts = timeline[-1]["timestamp"] if n_ticks else "—"

    return {
        "sample_ticks": n_ticks,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "duration_s": duration_s,
        "effective_include_lo": effective_include_lo,
        "avg_rx_kbps": avg_rx_kbps,
        "avg_tx_kbps": avg_tx_kbps,
        "peak_rx_kbps": peak_rx_kbps,
        "peak_tx_kbps": peak_tx_kbps,
        "total_rx_bytes": agg_total_rx,
        "total_tx_bytes": agg_total_tx,
        "total_alerts": total_alerts,
        "status_counts": dict(status_counts),
        "timeline": timeline,
        "interfaces": iface_list,
    }


# ---------------------------------------------------------------------------
# Pure SVG Chart Builders
# ---------------------------------------------------------------------------

def build_throughput_svg(timeline: List[Dict[str, Any]]) -> str:
    """Build an SVG RX/TX throughput chart. Safe for empty, single-point, or zero logs."""
    W, H = 860, 260
    pad_l, pad_r, pad_t, pad_b = 68, 20, 20, 34
    plot_w = W - pad_l - pad_r
    plot_h = H - pad_t - pad_b

    if not timeline:
        return (
            f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">'
            f'<rect x="{pad_l}" y="{pad_t}" width="{plot_w}" height="{plot_h}" '
            f'fill="#0f172a" stroke="#1e293b" rx="4"/>'
            f'<text x="{W/2:.1f}" y="{H/2:.1f}" fill="#94a3b8" font-size="14" '
            f'text-anchor="middle">No samples recorded in CSV</text></svg>'
        )

    rx_vals = [p["rx_kbps"] for p in timeline]
    tx_vals = [p["tx_kbps"] for p in timeline]
    raw_max = max(max(rx_vals), max(tx_vals), 0.0)
    # Use 1.0 KB/s scale ceiling when traffic is all zero so graph renders cleanly
    y_max = raw_max * 1.1 if raw_max > 0.0 else 1.0

    parts: List[str] = [
        f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect x="{pad_l}" y="{pad_t}" width="{plot_w}" height="{plot_h}" fill="#0f172a" stroke="#1e293b" rx="4"/>',
    ]

    # Horizontal gridlines & Y labels
    for i in range(5):
        frac = i / 4.0
        y = pad_t + plot_h * frac
        val = y_max * (1.0 - frac)
        parts.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{W - pad_r}" y2="{y:.1f}" '
            f'stroke="#1e293b" stroke-dasharray="3,3"/>'
        )
        parts.append(
            f'<text x="{pad_l - 8}" y="{y + 4:.1f}" fill="#94a3b8" font-size="11" '
            f'text-anchor="end">{html.escape(format_speed_kbps(val))}</text>'
        )

    def to_xy(vals: List[float]) -> List[Tuple[float, float]]:
        n = len(vals)
        pts: List[Tuple[float, float]] = []
        for idx, v in enumerate(vals):
            if n == 1:
                x = pad_l + plot_w / 2.0
            else:
                x = pad_l + (idx / (n - 1)) * plot_w
            y = pad_t + plot_h - min(1.0, max(0.0, v / y_max)) * plot_h
            pts.append((x, y))
        return pts

    rx_pts = to_xy(rx_vals)
    tx_pts = to_xy(tx_vals)
    base_y = pad_t + plot_h

    if len(timeline) == 1:
        rx_x, rx_y = rx_pts[0]
        tx_x, tx_y = tx_pts[0]
        parts.append(f'<circle cx="{rx_x:.1f}" cy="{rx_y:.1f}" r="4.5" fill="#38bdf8"/>')
        parts.append(f'<circle cx="{tx_x:.1f}" cy="{tx_y:.1f}" r="4.5" fill="#a78bfa"/>')
    else:
        rx_str = " ".join(f"{x:.1f},{y:.1f}" for x, y in rx_pts)
        tx_str = " ".join(f"{x:.1f},{y:.1f}" for x, y in tx_pts)
        parts.append(
            f'<polygon fill="rgba(56,189,248,0.14)" '
            f'points="{rx_pts[0][0]:.1f},{base_y:.1f} {rx_str} {rx_pts[-1][0]:.1f},{base_y:.1f}"/>'
        )
        parts.append(
            f'<polygon fill="rgba(167,139,250,0.12)" '
            f'points="{tx_pts[0][0]:.1f},{base_y:.1f} {tx_str} {tx_pts[-1][0]:.1f},{base_y:.1f}"/>'
        )
        parts.append(f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="{rx_str}"/>')
        parts.append(f'<polyline fill="none" stroke="#a78bfa" stroke-width="2.2" points="{tx_str}"/>')

    # Alert markers along top edge
    n = len(timeline)
    for idx, tick in enumerate(timeline):
        if tick["alerts"] > 0:
            x = pad_l + (plot_w / 2.0 if n == 1 else (idx / (n - 1)) * plot_w)
            parts.append(
                f'<line x1="{x:.1f}" y1="{pad_t}" x2="{x:.1f}" y2="{base_y:.1f}" '
                f'stroke="rgba(239,68,68,0.45)" stroke-width="1.2" stroke-dasharray="2,2"/>'
            )
            parts.append(f'<circle cx="{x:.1f}" cy="{pad_t + 6}" r="3.5" fill="#ef4444"/>')

    # X-axis start / mid / end labels
    t_start = timeline[0]["timestamp"]
    t_end = timeline[-1]["timestamp"]
    parts.append(
        f'<text x="{pad_l}" y="{H - 10}" fill="#94a3b8" font-size="11">{html.escape(t_start)}</text>'
    )
    if n >= 3:
        t_mid = timeline[n // 2]["timestamp"]
        parts.append(
            f'<text x="{pad_l + plot_w / 2:.1f}" y="{H - 10}" fill="#94a3b8" font-size="11" '
            f'text-anchor="middle">{html.escape(t_mid)}</text>'
        )
    if n > 1:
        parts.append(
            f'<text x="{W - pad_r}" y="{H - 10}" fill="#94a3b8" font-size="11" '
            f'text-anchor="end">{html.escape(t_end)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def build_interface_bar_svg(interfaces: List[Dict[str, Any]]) -> str:
    """Build an SVG horizontal bar chart comparing total RX vs TX per interface."""
    W = 860
    if not interfaces:
        return (
            f'<svg viewBox="0 0 {W} 110" xmlns="http://www.w3.org/2000/svg">'
            f'<text x="{W/2:.1f}" y="58" fill="#94a3b8" font-size="13" text-anchor="middle">'
            f'No interface data available</text></svg>'
        )

    row_h = 44
    pad_l, pad_r, pad_t, pad_b = 110, 120, 16, 16
    H = pad_t + pad_b + row_h * len(interfaces)
    bar_max_w = W - pad_l - pad_r
    max_bytes = max(
        max((i["total_rx_bytes"] for i in interfaces), default=0),
        max((i["total_tx_bytes"] for i in interfaces), default=0),
        1,
    )

    parts = [f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">']
    for idx, iface in enumerate(interfaces):
        y0 = pad_t + idx * row_h
        rx_b = iface["total_rx_bytes"]
        tx_b = iface["total_tx_bytes"]
        rx_w = (rx_b / max_bytes) * bar_max_w if rx_b > 0 else 0.0
        tx_w = (tx_b / max_bytes) * bar_max_w if tx_b > 0 else 0.0

        parts.append(
            f'<text x="{pad_l - 10}" y="{y0 + 22}" fill="#e2e8f0" font-size="12" '
            f'font-family="monospace" text-anchor="end">{html.escape(iface["name"])}</text>'
        )
        # RX bar
        parts.append(
            f'<rect x="{pad_l}" y="{y0 + 4}" width="{max(2.0 if rx_b > 0 else 0.0, rx_w):.1f}" '
            f'height="13" rx="2" fill="#38bdf8"/>'
        )
        parts.append(
            f'<text x="{pad_l + rx_w + 6:.1f}" y="{y0 + 14}" fill="#94a3b8" font-size="10">'
            f'RX {html.escape(format_bytes(rx_b))}</text>'
        )
        # TX bar
        parts.append(
            f'<rect x="{pad_l}" y="{y0 + 21}" width="{max(2.0 if tx_b > 0 else 0.0, tx_w):.1f}" '
            f'height="13" rx="2" fill="#a78bfa"/>'
        )
        parts.append(
            f'<text x="{pad_l + tx_w + 6:.1f}" y="{y0 + 31}" fill="#94a3b8" font-size="10">'
            f'TX {html.escape(format_bytes(tx_b))}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def build_status_strip_svg(timeline: List[Dict[str, Any]]) -> str:
    """Build a compact SVG timeline showing ONLINE / LINK UP / OFFLINE segments."""
    W, H = 860, 44
    if not timeline:
        return (
            f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">'
            f'<rect x="0" y="8" width="{W}" height="24" rx="4" fill="#1e293b"/>'
            f'<text x="{W/2:.1f}" y="24" fill="#94a3b8" font-size="11" text-anchor="middle">'
            f'No status timeline</text></svg>'
        )

    color_map = {
        "ONLINE": "#22c55e",
        "LINK UP / NO INTERNET": "#f59e0b",
        "OFFLINE": "#ef4444",
    }
    n = len(timeline)
    seg_w = W / n
    parts = [f'<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">']
    for idx, tick in enumerate(timeline):
        col = color_map.get(tick["status"], "#64748b")
        x = idx * seg_w
        parts.append(
            f'<rect x="{x:.2f}" y="8" width="{max(1.0, seg_w + 0.4):.2f}" height="24" fill="{col}">'
            f'<title>{html.escape(tick["timestamp"])} - {html.escape(tick["status"])}</title></rect>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# HTML Rendering
# ---------------------------------------------------------------------------

def render_report_html(summary: Dict[str, Any], title: str, csv_path: str) -> str:
    throughput_svg = build_throughput_svg(summary["timeline"])
    iface_bar_svg = build_interface_bar_svg(summary["interfaces"])
    status_strip_svg = build_status_strip_svg(summary["timeline"])

    combined_bytes = summary["total_rx_bytes"] + summary["total_tx_bytes"]
    scope_note = (
        "All interfaces (including loopback)"
        if summary["effective_include_lo"]
        else "Non-loopback interfaces"
    )

    if summary["interfaces"]:
        iface_rows_html = "\n".join(
            f"""<tr>
              <td class="mono"><strong>{html.escape(i['name'])}</strong></td>
              <td>{html.escape(i['last_state'])}</td>
              <td class="mono">{html.escape(i['last_ipv4'])}</td>
              <td>{html.escape(format_speed_kbps(i['avg_rx_kbps']))}</td>
              <td>{html.escape(format_speed_kbps(i['avg_tx_kbps']))}</td>
              <td>{html.escape(format_speed_kbps(i['peak_rx_kbps']))}</td>
              <td>{html.escape(format_speed_kbps(i['peak_tx_kbps']))}</td>
              <td>{html.escape(format_bytes(i['total_rx_bytes']))}</td>
              <td>{html.escape(format_bytes(i['total_tx_bytes']))}</td>
              <td>{i['last_rx_errs']} / {i['last_tx_errs']} (+{i['new_errs_sum']})</td>
            </tr>"""
            for i in summary["interfaces"]
        )
    else:
        iface_rows_html = (
            '<tr><td colspan="10" style="text-align:center;color:#94a3b8;">'
            "No interface samples recorded.</td></tr>"
        )

    status_badges = " ".join(
        f'<span class="pill">{html.escape(k)}: {v}</span>'
        for k, v in sorted(summary["status_counts"].items())
    ) or '<span class="pill">No samples</span>'

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)}</title>
  <style>
    :root {{
      --bg: #0b0f17;
      --panel: #121826;
      --border: #222c42;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --rx: #38bdf8;
      --tx: #a78bfa;
      --red: #ef4444;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 24px; background: var(--bg); color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; display: grid; gap: 16px; }}
    .card {{
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 16px 18px;
    }}
    h1 {{ margin: 0; font-size: 20px; }}
    h2 {{ margin: 0 0 12px 0; font-size: 15px; color: #cbd5e1; }}
    .sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }}
    .kpi-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }}
    .kpi-val {{ font-size: 21px; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }}
    .kpi-sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
    .legend {{ display: flex; gap: 16px; font-size: 12px; color: var(--muted); margin-bottom: 8px; flex-wrap: wrap; }}
    .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px; vertical-align: middle; }}
    .pill {{
      display: inline-block; background: #1e293b; border: 1px solid #334155;
      padding: 4px 9px; border-radius: 6px; font-size: 12px; margin-right: 6px;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }}
    th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    svg {{ display: block; width: 100%; height: auto; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>{html.escape(title)}</h1>
      <div class="sub">
        Source: <span class="mono">{html.escape(csv_path)}</span> |
        Window: {html.escape(summary['start_ts'])} to {html.escape(summary['end_ts'])} |
        Duration: {html.escape(format_duration(summary['duration_s']))} |
        Samples: {summary['sample_ticks']} |
        Scope: {html.escape(scope_note)}
      </div>
    </div>

    <div class="kpis">
      <div class="card">
        <div class="kpi-label">Average Speed (RX / TX)</div>
        <div class="kpi-val" style="color:var(--rx)">{html.escape(format_speed_kbps(summary['avg_rx_kbps']))}</div>
        <div class="kpi-sub">TX Avg: {html.escape(format_speed_kbps(summary['avg_tx_kbps']))}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Peak Speed (RX / TX)</div>
        <div class="kpi-val" style="color:var(--tx)">{html.escape(format_speed_kbps(summary['peak_rx_kbps']))}</div>
        <div class="kpi-sub">TX Peak: {html.escape(format_speed_kbps(summary['peak_tx_kbps']))}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Total Traffic</div>
        <div class="kpi-val">{html.escape(format_bytes(combined_bytes))}</div>
        <div class="kpi-sub">RX {html.escape(format_bytes(summary['total_rx_bytes']))} / TX {html.escape(format_bytes(summary['total_tx_bytes']))}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Total Alerts</div>
        <div class="kpi-val" style="color:var(--red)">{summary['total_alerts']}</div>
        <div class="kpi-sub">Recorded across session</div>
      </div>
    </div>

    <div class="card">
      <h2>Aggregate Throughput Over Time</h2>
      <div class="legend">
        <span><span class="dot" style="background:#38bdf8"></span>RX Speed</span>
        <span><span class="dot" style="background:#a78bfa"></span>TX Speed</span>
        <span><span class="dot" style="background:#ef4444"></span>Alert Triggered</span>
      </div>
      {throughput_svg}
    </div>

    <div class="card">
      <h2>Connectivity Status Timeline</h2>
      <div class="legend">
        <span><span class="dot" style="background:#22c55e"></span>ONLINE</span>
        <span><span class="dot" style="background:#f59e0b"></span>LINK UP / NO INTERNET</span>
        <span><span class="dot" style="background:#ef4444"></span>OFFLINE</span>
      </div>
      {status_strip_svg}
      <div style="margin-top:10px;">{status_badges}</div>
    </div>

    <div class="card">
      <h2>Total Traffic by Interface</h2>
      {iface_bar_svg}
    </div>

    <div class="card">
      <h2>Per-Interface Summary</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Interface</th>
              <th>Last State</th>
              <th>IPv4</th>
              <th>Avg RX</th>
              <th>Avg TX</th>
              <th>Peak RX</th>
              <th>Peak TX</th>
              <th>Total RX</th>
              <th>Total TX</th>
              <th>Errors (RX/TX, New)</th>
            </tr>
          </thead>
          <tbody>
            {iface_rows_html}
          </tbody>
        </table>
      </div>
    </div>
  </div>
</body>
</html>
"""


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate an HTML + SVG network report from netmon.py samples.csv."
    )
    parser.add_argument(
        "-i", "--input",
        default="samples.csv",
        help="Input CSV file path (default: samples.csv).",
    )
    parser.add_argument(
        "-o", "--output",
        default="report.html",
        help="Output HTML report path (default: report.html).",
    )
    parser.add_argument(
        "--include-lo",
        action="store_true",
        help="Include loopback (lo) in aggregate throughput and totals.",
    )
    parser.add_argument(
        "--title",
        default="Network Activity Report",
        help="Report title (default: Network Activity Report).",
    )
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()
    if not os.path.exists(args.input):
        print(f"Warning: {args.input} does not exist; generating empty report.", file=sys.stderr)

    summary = load_and_summarize(args.input, include_lo=args.include_lo)
    html_out = render_report_html(summary, title=args.title, csv_path=args.input)

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(html_out)

    print(
        f"Report written to {args.output} "
        f"({summary['sample_ticks']} samples, "
        f"RX {format_bytes(summary['total_rx_bytes'])}, "
        f"TX {format_bytes(summary['total_tx_bytes'])}, "
        f"alerts {summary['total_alerts']})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
