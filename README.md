# Linux Network Activity Monitor (`netmon`)

A **Python 3 standard-library-only** network monitoring toolkit for Linux.

## Features

- **Per-Interface Telemetry** (`/proc/net/dev` & `/sys/class/net/<iface>/operstate`):
  - Operstate (`up`, `down`, `unknown`), IPv4 address via `SIOCGIFADDR` `ioctl`
  - RX/TX speed (`KB/s` / `MB/s`), session RX/TX totals, RX/TX error counts
  - Unicode sparkline (`▁▂▃▄▅▆▇█`) of recent total speed
  - Safe handling of counter resets/wraps and interfaces added/removed mid-session
- **Background Internet Reachability Checker**:
  - Dedicated daemon thread checks TCP connectivity to `8.8.8.8` and `1.1.1.1` on ports `53` and `443` (`1 s` timeout) every `5 s`
  - Main loop reads only the cached result and reports `ONLINE`, `LINK UP / NO INTERNET`, or `OFFLINE`
- **Alerts & Event Logging**:
  - Triggers on RX speed (`KB/s`), TX speed (`KB/s`), total session usage (`MB`), network status changes, and new packet errors
  - Per-key cooldown (`--cooldown`), red ANSI terminal output, `events.log` persistence, and optional terminal bell (`--bell`)
- **Top 3 Programs by Established Connections**:
  - Uses `ss -H -t -u -p state established` and ranks the top 3 programs by **established connection count** (not bandwidth)
- **Optional Local Web Dashboard (`--web PORT`)**:
  - Serves a live HTML + JS + pure-SVG dashboard and JSON endpoint (`/api/state`) on `127.0.0.1:PORT` using `http.server`
- **CSV Recording & Standalone HTML/SVG Report (`netmon_report.py`)**:
  - Saves every sample to `samples.csv` and prints a session summary on `Ctrl+C`
  - `netmon_report.py` converts `samples.csv` into a self-contained `report.html` with SVG throughput charts, status timeline, per-interface breakdown, averages/peaks, totals, and alert counts (handles empty and zero-traffic logs safely)

## Requirements

- Linux (`/proc/net/dev`, `/sys/class/net/<iface>/operstate`, `ss` from `iproute2`)
- Python 3.8+ (standard library only — zero third-party packages)

## Quick Start

```bash
# Run terminal monitor (1s interval, default alert limits)
python3 netmon.py

# Run with custom thresholds, terminal bell, and local web dashboard
python3 netmon.py -i 1 --rx-limit 2048 --tx-limit 1024 --usage-limit 100 --cooldown 15 --bell --web 8080

# Generate HTML report from recorded samples.csv
python3 netmon_report.py -i samples.csv -o report.html
```

> Tip: Running `sudo python3 netmon.py` grants `ss` full visibility into process names owned by other users or root.

## CLI Options

### `netmon.py`

| Flag | Default | Description |
| --- | --- | --- |
| `-i`, `--interval` | `1.0` | Sampling interval in seconds |
| `--check-interval` | `5.0` | Background internet check interval in seconds |
| `--rx-limit` | `10240` | RX speed alert limit in KB/s (`0` disables) |
| `--tx-limit` | `5120` | TX speed alert limit in KB/s (`0` disables) |
| `--usage-limit` | `500` | Session total RX+TX alert limit in MB (`0` disables) |
| `--cooldown` | `30` | Cooldown seconds between repeated alerts of the same type |
| `--bell` | `false` | Emit terminal bell (`\a`) on new alerts |
| `--web PORT` | `None` | Serve live web dashboard on `127.0.0.1:PORT` |
| `--csv` | `samples.csv` | Output CSV file path |
| `--append` | `false` | Append to existing CSV instead of overwriting |
| `--events-log` | `events.log` | Alert log file path |
| `--include-lo` | `false` | Include `lo` in aggregate speed/usage totals and alerts |
| `--no-clear` | `false` | Do not clear terminal between updates |
| `--no-color` | `false` | Disable ANSI terminal colors |
| `--spark-width` | `20` | Width of per-interface text sparklines |

### `netmon_report.py`

| Flag | Default | Description |
| --- | --- | --- |
| `-i`, `--input` | `samples.csv` | Input CSV path |
| `-o`, `--output` | `report.html` | Output HTML report path |
| `--include-lo` | `false` | Include `lo` in aggregate totals and charts |
| `--title` | `Network Activity Report` | Custom HTML report title |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
