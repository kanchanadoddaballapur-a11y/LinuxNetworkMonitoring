import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  FileText,
  Play,
  RefreshCw,
  WifiOff,
} from 'lucide-react';

interface InterfaceMetric {
  name: string;
  state: string;
  ipv4: string;
  rx_kbps: number;
  tx_kbps: number;
  session_rx_bytes: number;
  session_tx_bytes: number;
  rx_errs: number;
  tx_errs: number;
  history: number[];
}

interface HistoryPoint {
  t: string;
  rx_kbps: number;
  tx_kbps: number;
}

interface TopProgram {
  program: string;
  connections: number;
}

interface AlertEntry {
  timestamp: string;
  kind: string;
  message: string;
}

interface MonitorConfig {
  interval: number;
  rxLimit: number;
  txLimit: number;
  usageLimit: number;
  cooldown: number;
  includeLo: boolean;
}

interface MonitorState {
  timestamp: string;
  uptime: string;
  interval: number;
  samples: number;
  include_lo: boolean;
  network_status: 'ONLINE' | 'LINK UP / NO INTERNET' | 'OFFLINE';
  totals: {
    rx_kbps: number;
    tx_kbps: number;
    session_rx_bytes: number;
    session_tx_bytes: number;
    total_alerts: number;
  };
  interfaces: InterfaceMetric[];
  history: HistoryPoint[];
  top_programs: TopProgram[];
  top_programs_note: string | null;
  recent_alerts: AlertEntry[];
  config?: MonitorConfig;
}

interface ProjectFileInfo {
  path: string;
  exists: boolean;
  size: number;
}

type ActiveView = 'logo' | 'monitor' | 'report' | 'files';

const LOGO_EMBLEM_SRC = '/src/assets/images/netmon_logo_emblem_1795150840537.jpg';

function NetMonSvgIcon({ size = 32, inverted = false }: { size?: number; inverted?: boolean }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 128 128"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <rect width="128" height="128" rx="28" fill={inverted ? '#0284c7' : '#0c2d57'} />
      <path
        d="M22 64h14l14-26 14 40 14-28 12 14h16"
        stroke={inverted ? '#f0f9ff' : '#5cc8ff'}
        strokeWidth="7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M64 24l32 32M64 104L32 72"
        stroke={inverted ? '#f0f9ff' : '#5cc8ff'}
        strokeWidth="6"
        strokeLinecap="round"
      />
      <circle cx="64" cy="64" r="6" fill={inverted ? '#f0f9ff' : '#5cc8ff'} />
    </svg>
  );
}

function formatBytes(numBytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = Math.max(0, numBytes || 0);
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(2)} ${units[idx]}`;
}

function formatSpeed(kbps: number): string {
  const val = Math.max(0, kbps || 0);
  return val >= 1024 ? `${(val / 1024).toFixed(2)} MB/s` : `${val.toFixed(1)} KB/s`;
}

function InlineSparkline({ values }: { values: number[] }) {
  const width = 128;
  const height = 24;
  if (!values || values.length === 0) {
    return <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true" />;
  }
  const maxVal = Math.max(...values, 0);
  const points = values
    .map((v, idx) => {
      const x = values.length === 1 ? width / 2 : (idx / (values.length - 1)) * width;
      const y = maxVal <= 0 ? height - 3 : height - 3 - (v / maxVal) * (height - 6);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="block" aria-hidden="true">
      {values.length === 1 ? (
        <circle cx={width / 2} cy={height - 3} r={2.5} fill="#0284c7" />
      ) : (
        <polyline fill="none" stroke="#0284c7" strokeWidth="1.75" points={points} />
      )}
    </svg>
  );
}

function ThroughputChart({ history }: { history: HistoryPoint[] }) {
  const W = 760;
  const H = 236;
  const padL = 72;
  const padR = 16;
  const padT = 16;
  const padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  if (history.length === 0) {
    return (
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto block">
        <rect x={padL} y={padT} width={plotW} height={plotH} fill="#f0f9ff" stroke="#bae6fd" rx="4" />
        <text x={W / 2} y={H / 2} fill="#0369a1" fontSize="13" textAnchor="middle">
          Collecting initial interface samples...
        </text>
      </svg>
    );
  }

  const rxVals = history.map((p) => p.rx_kbps);
  const txVals = history.map((p) => p.tx_kbps);
  const rawMax = Math.max(...rxVals, ...txVals, 0);
  const yMax = rawMax > 0 ? rawMax * 1.1 : 1.0;

  const toPoints = (vals: number[]) =>
    vals.map((v, i) => {
      const x = vals.length === 1 ? padL + plotW / 2 : padL + (i / (vals.length - 1)) * plotW;
      const y = padT + plotH - Math.min(1, Math.max(0, v / yMax)) * plotH;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });

  const rxPts = toPoints(rxVals);
  const txPts = toPoints(txVals);
  const baseY = padT + plotH;

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto block">
      <rect x={padL} y={padT} width={plotW} height={plotH} fill="#f0f9ff" stroke="#bae6fd" rx="4" />
      {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
        const y = padT + plotH * frac;
        const label = formatSpeed(yMax * (1 - frac));
        return (
          <g key={frac}>
            <line
              x1={padL}
              y1={y}
              x2={W - padR}
              y2={y}
              stroke="#bae6fd"
              strokeDasharray="3,3"
            />
            <text
              x={padL - 8}
              y={y + 4}
              fill="#0369a1"
              fontSize="11"
              textAnchor="end"
              className="font-mono"
            >
              {label}
            </text>
          </g>
        );
      })}

      {history.length === 1 ? (
        <>
          <circle cx={padL + plotW / 2} cy={Number(rxPts[0].split(',')[1])} r={4} fill="#0284c7" />
          <circle cx={padL + plotW / 2} cy={Number(txPts[0].split(',')[1])} r={4} fill="#4f46e5" />
        </>
      ) : (
        <>
          <polygon
            fill="rgba(2,132,199,0.14)"
            points={`${padL},${baseY} ${rxPts.join(' ')} ${padL + plotW},${baseY}`}
          />
          <polygon
            fill="rgba(79,70,229,0.10)"
            points={`${padL},${baseY} ${txPts.join(' ')} ${padL + plotW},${baseY}`}
          />
          <polyline fill="none" stroke="#0284c7" strokeWidth="2.2" points={rxPts.join(' ')} />
          <polyline fill="none" stroke="#4f46e5" strokeWidth="2.2" points={txPts.join(' ')} />
        </>
      )}

      <text x={padL} y={H - 8} fill="#0369a1" fontSize="11" className="font-mono">
        {history[0].t}
      </text>
      {history.length > 1 && (
        <text x={W - padR} y={H - 8} fill="#0369a1" fontSize="11" textAnchor="end" className="font-mono">
          {history[history.length - 1].t}
        </text>
      )}
    </svg>
  );
}

export default function App() {
  const [view, setView] = useState<ActiveView>('logo');
  const [state, setState] = useState<MonitorState | null>(null);
  const [stateError, setStateError] = useState<string | null>(null);

  // Configurable thresholds matching netmon.py argparse flags
  const [configDraft, setConfigDraft] = useState<MonitorConfig>({
    interval: 1,
    rxLimit: 10240,
    txLimit: 5120,
    usageLimit: 500,
    cooldown: 30,
    includeLo: false,
  });
  const [configInitialized, setConfigInitialized] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [configMessage, setConfigMessage] = useState<string | null>(null);
  const [clearingAlerts, setClearingAlerts] = useState(false);

  // Report state
  const [reportHtml, setReportHtml] = useState<string>('');
  const [reportSummary, setReportSummary] = useState<string>('');
  const [generatingReport, setGeneratingReport] = useState(false);

  // Files & tests state
  const [files, setFiles] = useState<ProjectFileInfo[]>([]);
  const [selectedFile, setSelectedFile] = useState<string>('netmon.py');
  const [fileContent, setFileContent] = useState<string>('');
  const [loadingFile, setLoadingFile] = useState(false);
  const [testOutput, setTestOutput] = useState<string>('');
  const [runningTests, setRunningTests] = useState(false);

  // Logo fallback state
  const [logoImgFailed, setLogoImgFailed] = useState(false);

  const fetchState = useCallback(async () => {
    try {
      const res = await fetch('/api/state', { cache: 'no-store' });
      const data = await res.json();
      if (!res.ok) {
        setStateError(data.detail || data.error || 'Waiting for monitor...');
        return;
      }
      setState(data);
      setStateError(null);
      if (!configInitialized && data.config) {
        setConfigDraft(data.config);
        setConfigInitialized(true);
      }
    } catch {
      setStateError('Unable to reach local monitor service.');
    }
  }, [configInitialized]);

  useEffect(() => {
    fetchState();
    const id = setInterval(fetchState, 1000);
    return () => clearInterval(id);
  }, [fetchState]);

  const loadFilesList = useCallback(async () => {
    try {
      const res = await fetch('/api/files');
      if (!res.ok) return;
      const data = await res.json();
      setFiles(data.files ?? []);
    } catch {
      // Ignore transient load errors
    }
  }, []);

  const openProjectFile = useCallback(async (relPath: string) => {
    setSelectedFile(relPath);
    setLoadingFile(true);
    try {
      const res = await fetch(`/api/file?path=${encodeURIComponent(relPath)}`);
      const data = await res.json();
      setFileContent(data.content ?? '');
    } catch {
      setFileContent('Failed to load file contents.');
    } finally {
      setLoadingFile(false);
    }
  }, []);

  useEffect(() => {
    if (view === 'files') {
      loadFilesList();
      openProjectFile(selectedFile);
    }
  }, [view, loadFilesList, openProjectFile, selectedFile]);

  const handleGenerateReport = async () => {
    setGeneratingReport(true);
    try {
      const res = await fetch('/api/report', { method: 'POST' });
      const data = await res.json();
      if (res.ok) {
        setReportHtml(data.html ?? '');
        setReportSummary(data.summary ?? 'Generated report.html');
        setView('report');
      } else {
        setReportSummary(data.error || 'Failed to generate report.');
      }
    } finally {
      setGeneratingReport(false);
    }
  };

  const handleApplyConfig = async () => {
    setSavingConfig(true);
    setConfigMessage(null);
    try {
      const res = await fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(configDraft),
      });
      if (res.ok) {
        setConfigMessage('Monitor restarted with updated thresholds.');
      } else {
        setConfigMessage('Failed to apply configuration.');
      }
    } finally {
      setSavingConfig(false);
    }
  };

  const handleRunTests = async () => {
    setRunningTests(true);
    try {
      const res = await fetch('/api/tests', { method: 'POST' });
      const data = await res.json();
      setTestOutput(data.output || (data.ok ? 'All tests passed.' : 'Tests failed.'));
    } finally {
      setRunningTests(false);
    }
  };

  const handleClearAlerts = async () => {
    setClearingAlerts(true);
    try {
      const res = await fetch('/api/alerts/clear', { method: 'POST' });
      if (res.ok) {
        setState((prev) =>
          prev
            ? {
                ...prev,
                recent_alerts: [],
                totals: { ...prev.totals, total_alerts: 0 },
              }
            : prev,
        );
        await fetchState();
      }
    } finally {
      setClearingAlerts(false);
    }
  };

  const statusText = state?.network_status ?? 'OFFLINE';
  const statusColor =
    statusText === 'ONLINE'
      ? 'text-emerald-700'
      : statusText === 'OFFLINE'
        ? 'text-rose-700'
        : 'text-amber-700';

  const breadcrumbLabel =
    view === 'monitor'
      ? 'Network Monitor / Live Telemetry'
      : view === 'report'
        ? 'Network Monitor / HTML Report'
        : 'Network Monitor / Project Files & Tests';

  if (view === 'logo') {
    return (
      <button
        type="button"
        onClick={() => setView('monitor')}
        aria-label="Enter netMonLinux interface"
        className="min-h-screen w-full bg-sky-50 flex flex-col items-center justify-center gap-6 p-8 cursor-pointer transition-colors hover:bg-sky-100/70 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
      >
        {logoImgFailed ? (
          <NetMonSvgIcon size={160} />
        ) : (
          <img
            src={LOGO_EMBLEM_SRC}
            alt="netMonLinux logo"
            referrerPolicy="no-referrer"
            onError={() => setLogoImgFailed(true)}
            className="w-40 h-40 rounded-3xl object-cover border border-sky-200 shadow-sm"
          />
        )}
        <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-sky-950">
          NetMon Linux
        </h1>
      </button>
    );
  }

  return (
    <div className="min-h-screen bg-sky-50 text-sky-950 flex flex-col lg:flex-row">
      {/* Sidebar Navigation */}
      <aside className="w-full lg:w-60 shrink-0 bg-sky-100 border-b lg:border-b-0 lg:border-r border-sky-200 p-4 flex flex-col justify-between gap-6">
        <div>
          <button
            type="button"
            onClick={() => setView('logo')}
            className="w-full px-2 py-2 border-b border-sky-200 mb-4 flex items-center gap-2.5 text-left hover:opacity-80 transition-opacity cursor-pointer"
          >
            {logoImgFailed ? (
              <NetMonSvgIcon size={28} />
            ) : (
              <img
                src={LOGO_EMBLEM_SRC}
                alt="netMonLinux logo"
                referrerPolicy="no-referrer"
                onError={() => setLogoImgFailed(true)}
                className="w-7 h-7 rounded-md object-cover border border-sky-200 shrink-0"
              />
            )}
            <div className="text-base font-semibold tracking-tight text-sky-950">netMonLinux</div>
          </button>

          <nav className="flex lg:flex-col gap-1 overflow-x-auto">
            <button
              type="button"
              onClick={() => setView('monitor')}
              className={`flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                view === 'monitor'
                  ? 'bg-sky-600 text-white'
                  : 'text-sky-900 hover:text-sky-950 hover:bg-sky-200/70'
              }`}
            >
              <Activity className="w-4 h-4 shrink-0" />
              <span>Live Monitor</span>
            </button>

            <button
              type="button"
              onClick={() => setView('report')}
              className={`flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                view === 'report'
                  ? 'bg-sky-600 text-white'
                  : 'text-sky-900 hover:text-sky-950 hover:bg-sky-200/70'
              }`}
            >
              <FileText className="w-4 h-4 shrink-0" />
              <span>HTML Report</span>
            </button>
          </nav>
        </div>

        <div className="hidden lg:block px-2 pt-4 border-t border-sky-200 text-xs text-sky-700 space-y-1.5">
          <div>Files in workspace</div>
          <div className="font-mono text-sky-950">netmon.py</div>
          <div className="font-mono text-sky-950">netmon_report.py</div>
          <div className="font-mono text-sky-950">tests/test_netmon.py</div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="px-6 py-4 border-b border-sky-200 bg-white/90 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-sm font-semibold text-sky-950">{breadcrumbLabel}</div>
            <div className="text-xs text-sky-700 mt-0.5 flex flex-wrap items-center gap-2 font-mono tabular-nums">
              <span className={`inline-flex items-center gap-1.5 font-semibold ${statusColor}`}>
                {statusText === 'ONLINE' ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : statusText === 'OFFLINE' ? (
                  <WifiOff className="w-3.5 h-3.5" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5" />
                )}
                <span>{statusText}</span>
              </span>
              <span aria-hidden="true">·</span>
              <span>Samples: {state?.samples ?? 0}</span>
              <span aria-hidden="true">·</span>
              <span>Uptime: {state?.uptime ?? '00:00:00'}</span>
              <span aria-hidden="true">·</span>
              <span>Updated: {state?.timestamp ?? '—'}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleGenerateReport}
              disabled={generatingReport}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-sky-600 hover:bg-sky-700 disabled:opacity-50 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {generatingReport ? 'Generating...' : 'Generate HTML Report'}
            </button>
          </div>
        </header>

        <main className="p-6 max-w-6xl w-full mx-auto space-y-6">
          {view === 'monitor' && (
            <>
              {stateError && !state && (
                <div className="p-4 rounded-lg border border-amber-300 bg-amber-50 text-amber-900 text-sm">
                  {stateError}
                </div>
              )}

              {/* KPI Grid */}
              <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                <div className="bg-white border border-sky-200 rounded-lg p-4">
                  <div className="text-xs text-sky-700">Aggregate RX Speed</div>
                  <div className="text-2xl font-semibold text-sky-600 font-mono tabular-nums mt-1.5">
                    {formatSpeed(state?.totals.rx_kbps ?? 0)}
                  </div>
                  <div className="text-xs text-sky-700 font-mono tabular-nums mt-1">
                    Session: {formatBytes(state?.totals.session_rx_bytes ?? 0)}
                  </div>
                </div>

                <div className="bg-white border border-sky-200 rounded-lg p-4">
                  <div className="text-xs text-sky-700">Aggregate TX Speed</div>
                  <div className="text-2xl font-semibold text-indigo-600 font-mono tabular-nums mt-1.5">
                    {formatSpeed(state?.totals.tx_kbps ?? 0)}
                  </div>
                  <div className="text-xs text-sky-700 font-mono tabular-nums mt-1">
                    Session: {formatBytes(state?.totals.session_tx_bytes ?? 0)}
                  </div>
                </div>

                <div className="bg-white border border-sky-200 rounded-lg p-4">
                  <div className="text-xs text-sky-700">Combined Session Usage</div>
                  <div className="text-2xl font-semibold text-sky-950 font-mono tabular-nums mt-1.5">
                    {formatBytes(
                      (state?.totals.session_rx_bytes ?? 0) + (state?.totals.session_tx_bytes ?? 0),
                    )}
                  </div>
                  <div className="text-xs text-sky-700 mt-1">
                    {state?.include_lo ? 'All interfaces (including lo)' : 'Non-loopback interfaces'}
                  </div>
                </div>

                <div className="bg-white border border-sky-200 rounded-lg p-4">
                  <div className="text-xs text-sky-700">Alerts Triggered</div>
                  <div className="text-2xl font-semibold text-rose-600 font-mono tabular-nums mt-1.5">
                    {state?.totals.total_alerts ?? 0}
                  </div>
                  <div className="text-xs text-sky-700 mt-1">Logged to events.log</div>
                </div>
              </section>

              {/* Throughput Chart + Top Programs & Alerts */}
              <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                <div className="lg:col-span-2 bg-white border border-sky-200 rounded-lg p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                    <h2 className="text-sm font-semibold text-sky-950">
                      Aggregate Throughput (KB/s)
                    </h2>
                    <div className="flex items-center gap-4 text-xs text-sky-700">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-xs bg-sky-600 inline-block" />
                        RX Speed
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-xs bg-indigo-600 inline-block" />
                        TX Speed
                      </span>
                    </div>
                  </div>
                  <ThroughputChart history={state?.history ?? []} />
                </div>

                <div className="bg-white border border-sky-200 rounded-lg p-4 flex flex-col gap-5">
                  <div>
                    <h2 className="text-sm font-semibold text-sky-950 mb-2">
                      Top 3 Programs (Connections)
                    </h2>
                    {state && state.top_programs.length > 0 ? (
                      <table className="w-full text-xs">
                        <thead>
                          <tr className="text-sky-700 border-b border-sky-200">
                            <th className="py-1.5 text-left font-medium">Program</th>
                            <th className="py-1.5 text-right font-medium">Established</th>
                          </tr>
                        </thead>
                        <tbody>
                          {state.top_programs.map((p) => (
                            <tr key={p.program} className="border-b border-sky-100 last:border-0">
                              <td className="py-2 font-mono text-sky-950">{p.program}</td>
                              <td className="py-2 text-right font-mono tabular-nums text-sky-900 font-semibold">
                                {p.connections}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    ) : (
                      <p className="text-xs text-sky-700">
                        {state?.top_programs_note || 'No established connections detected.'}
                      </p>
                    )}
                  </div>

                  <div className="pt-3 border-t border-sky-200">
                    <div className="flex items-center justify-between gap-2 mb-2">
                      <h2 className="text-sm font-semibold text-sky-950">Recent Alerts</h2>
                      <button
                        type="button"
                        onClick={handleClearAlerts}
                        disabled={
                          clearingAlerts ||
                          ((state?.recent_alerts.length ?? 0) === 0 &&
                            (state?.totals.total_alerts ?? 0) === 0)
                        }
                        className="px-2.5 py-1 rounded border border-sky-200 bg-sky-50 hover:bg-sky-100 disabled:opacity-40 disabled:cursor-not-allowed text-xs font-medium text-sky-900 transition-colors cursor-pointer"
                      >
                        {clearingAlerts ? 'Clearing...' : 'Clear alerts'}
                      </button>
                    </div>
                    {state && state.recent_alerts.length > 0 ? (
                      <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
                        {state.recent_alerts.slice(0, 5).map((a, idx) => (
                          <div
                            key={`${a.timestamp}-${a.kind}-${idx}`}
                            className="text-xs p-2 rounded border border-rose-200 bg-rose-50 text-rose-900"
                          >
                            <span className="font-mono text-rose-700 font-semibold mr-1.5">
                              {a.timestamp}
                            </span>
                            <span>{a.message}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-sky-700">No alerts triggered in current session.</p>
                    )}
                  </div>
                </div>
              </section>

              {/* Per-Interface Table */}
              <section className="bg-white border border-sky-200 rounded-lg p-4">
                <h2 className="text-sm font-semibold text-sky-950 mb-3">Network Interfaces</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm tabular-nums">
                    <thead>
                      <tr className="text-xs text-sky-700 border-b border-sky-200">
                        <th className="py-2 px-2 text-left font-medium">Interface</th>
                        <th className="py-2 px-2 text-left font-medium">State</th>
                        <th className="py-2 px-2 text-left font-medium">IPv4</th>
                        <th className="py-2 px-2 text-right font-medium">RX Speed</th>
                        <th className="py-2 px-2 text-right font-medium">TX Speed</th>
                        <th className="py-2 px-2 text-right font-medium">Session RX</th>
                        <th className="py-2 px-2 text-right font-medium">Session TX</th>
                        <th className="py-2 px-2 text-right font-medium">Errors (RX/TX)</th>
                        <th className="py-2 px-2 text-right font-medium">Recent Total</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(state?.interfaces ?? []).map((iface) => {
                        const stateCls =
                          iface.state === 'up'
                            ? 'text-emerald-700'
                            : iface.state === 'down'
                              ? 'text-rose-700'
                              : 'text-amber-700';
                        return (
                          <tr
                            key={iface.name}
                            className="border-b border-sky-100 last:border-0 hover:bg-sky-50/80"
                          >
                            <td className="py-2.5 px-2 font-mono font-semibold text-sky-950">
                              {iface.name}
                            </td>
                            <td className={`py-2.5 px-2 font-mono text-xs font-medium ${stateCls}`}>
                              {iface.state}
                            </td>
                            <td className="py-2.5 px-2 font-mono text-xs text-sky-800">
                              {iface.ipv4}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono text-sky-700 font-medium">
                              {formatSpeed(iface.rx_kbps)}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono text-indigo-700 font-medium">
                              {formatSpeed(iface.tx_kbps)}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono text-sky-950">
                              {formatBytes(iface.session_rx_bytes)}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono text-sky-950">
                              {formatBytes(iface.session_tx_bytes)}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono text-sky-800">
                              {iface.rx_errs} / {iface.tx_errs}
                            </td>
                            <td className="py-2.5 px-2">
                              <div className="flex justify-end">
                                <InlineSparkline values={iface.history} />
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* Alert & Sampling Config */}
              <section className="bg-white border border-sky-200 rounded-lg p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                  <h2 className="text-sm font-semibold text-sky-950">
                    Alert Thresholds &amp; Monitor Options
                  </h2>
                  {configMessage && (
                    <span className="text-xs font-medium text-emerald-700">{configMessage}</span>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end">
                  <label className="text-xs text-sky-800 block">
                    Interval (s)
                    <input
                      type="number"
                      min="0.5"
                      step="0.5"
                      value={configDraft.interval}
                      onChange={(e) =>
                        setConfigDraft((c) => ({ ...c, interval: Number(e.target.value) }))
                      }
                      className="mt-1 w-full bg-sky-50 border border-sky-200 rounded-md px-2.5 py-1.5 text-sm text-sky-950 font-mono focus:outline-none focus:border-sky-500"
                    />
                  </label>

                  <label className="text-xs text-sky-800 block">
                    RX Limit (KB/s)
                    <input
                      type="number"
                      min="0"
                      step="any"
                      value={configDraft.rxLimit}
                      onChange={(e) =>
                        setConfigDraft((c) => ({ ...c, rxLimit: Number(e.target.value) }))
                      }
                      className="mt-1 w-full bg-sky-50 border border-sky-200 rounded-md px-2.5 py-1.5 text-sm text-sky-950 font-mono focus:outline-none focus:border-sky-500"
                    />
                  </label>

                  <label className="text-xs text-sky-800 block">
                    TX Limit (KB/s)
                    <input
                      type="number"
                      min="0"
                      step="any"
                      value={configDraft.txLimit}
                      onChange={(e) =>
                        setConfigDraft((c) => ({ ...c, txLimit: Number(e.target.value) }))
                      }
                      className="mt-1 w-full bg-sky-50 border border-sky-200 rounded-md px-2.5 py-1.5 text-sm text-sky-950 font-mono focus:outline-none focus:border-sky-500"
                    />
                  </label>

                  <label className="text-xs text-sky-800 block">
                    Usage Limit (MB)
                    <input
                      type="number"
                      min="0"
                      step="any"
                      value={configDraft.usageLimit}
                      onChange={(e) =>
                        setConfigDraft((c) => ({ ...c, usageLimit: Number(e.target.value) }))
                      }
                      className="mt-1 w-full bg-sky-50 border border-sky-200 rounded-md px-2.5 py-1.5 text-sm text-sky-950 font-mono focus:outline-none focus:border-sky-500"
                    />
                  </label>

                  <label className="text-xs text-sky-800 block">
                    Cooldown (s)
                    <input
                      type="number"
                      min="0"
                      step="1"
                      value={configDraft.cooldown}
                      onChange={(e) =>
                        setConfigDraft((c) => ({ ...c, cooldown: Number(e.target.value) }))
                      }
                      className="mt-1 w-full bg-sky-50 border border-sky-200 rounded-md px-2.5 py-1.5 text-sm text-sky-950 font-mono focus:outline-none focus:border-sky-500"
                    />
                  </label>

                  <div className="flex items-center justify-between gap-3">
                    <label className="inline-flex items-center gap-2 text-xs text-sky-900 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={configDraft.includeLo}
                        onChange={(e) =>
                          setConfigDraft((c) => ({ ...c, includeLo: e.target.checked }))
                        }
                        className="rounded border-sky-300 text-sky-600 focus:ring-sky-500"
                      />
                      <span>Include lo</span>
                    </label>
                    <button
                      type="button"
                      onClick={handleApplyConfig}
                      disabled={savingConfig}
                      className="px-3.5 py-2 rounded-md bg-sky-600 hover:bg-sky-700 text-white text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {savingConfig ? 'Applying...' : 'Apply'}
                    </button>
                  </div>
                </div>
              </section>
            </>
          )}

          {view === 'report' && (
            <section className="space-y-4">
              <div className="bg-white border border-sky-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-sm font-semibold text-sky-950">
                    Standalone HTML &amp; SVG Report (netmon_report.py)
                  </h2>
                  <p className="text-xs text-sky-700 mt-1">
                    {reportSummary || 'Click Generate HTML Report to render samples.csv into report.html.'}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleGenerateReport}
                    disabled={generatingReport}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-sky-600 hover:bg-sky-700 text-white text-xs font-semibold whitespace-nowrap cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Refresh Report</span>
                  </button>
                  {reportHtml && (
                    <a
                      href="/api/report/download"
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-sky-300 hover:bg-sky-50 text-sky-900 text-xs font-medium whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download report.html</span>
                    </a>
                  )}
                </div>
              </div>

              {reportHtml ? (
                <div className="bg-white border border-sky-200 rounded-lg overflow-hidden">
                  <iframe
                    title="Generated Network Report"
                    srcDoc={reportHtml}
                    className="w-full h-[760px] border-0 bg-white"
                  />
                </div>
              ) : (
                <div className="bg-white border border-sky-200 rounded-lg p-12 text-center space-y-3">
                  <p className="text-sm text-sky-800">
                    No report generated yet in this view.
                  </p>
                  <button
                    type="button"
                    onClick={handleGenerateReport}
                    className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-700 text-white text-xs font-semibold cursor-pointer"
                  >
                    Generate report.html Now
                  </button>
                </div>
              )}
            </section>
          )}

          {view === 'files' && (
            <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="bg-white border border-sky-200 rounded-lg p-4 space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-sky-950">Project Files</h2>
                  <button
                    type="button"
                    onClick={loadFilesList}
                    className="text-xs text-sky-700 hover:text-sky-950 cursor-pointer"
                  >
                    Refresh
                  </button>
                </div>

                <div className="space-y-1">
                  {files.map((f) => (
                    <button
                      key={f.path}
                      type="button"
                      onClick={() => openProjectFile(f.path)}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-xs font-mono transition-colors cursor-pointer ${
                        selectedFile === f.path
                          ? 'bg-sky-600 text-white'
                          : 'text-sky-900 hover:bg-sky-100'
                      }`}
                    >
                      <span className="truncate">{f.path}</span>
                      <span
                        className={`ml-2 shrink-0 ${
                          selectedFile === f.path ? 'text-sky-100' : 'text-sky-600'
                        }`}
                      >
                        {f.exists ? formatBytes(f.size) : 'missing'}
                      </span>
                    </button>
                  ))}
                </div>

                <div className="pt-3 border-t border-sky-200 space-y-2">
                  <button
                    type="button"
                    onClick={handleRunTests}
                    disabled={runningTests}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{runningTests ? 'Running Tests...' : 'Run Python Unit Tests'}</span>
                  </button>
                  {testOutput && (
                    <pre className="p-3 rounded-md bg-sky-50 border border-sky-200 text-xs font-mono text-sky-950 overflow-x-auto whitespace-pre-wrap">
                      {testOutput}
                    </pre>
                  )}
                </div>
              </div>

              <div className="lg:col-span-2 bg-white border border-sky-200 rounded-lg p-4 flex flex-col">
                <div className="flex items-center justify-between pb-3 mb-3 border-b border-sky-200">
                  <span className="text-xs font-mono font-semibold text-sky-950">{selectedFile}</span>
                  <span className="text-xs text-sky-700">
                    {loadingFile ? 'Loading...' : `${fileContent.split('\n').length} lines`}
                  </span>
                </div>
                <pre className="flex-1 max-h-[680px] overflow-auto bg-sky-50/70 border border-sky-200 rounded-md p-4 text-xs font-mono text-sky-950 leading-relaxed">
                  {fileContent || '(Empty file)'}
                </pre>
              </div>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
