import { ChildProcess, execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const NETMON_WEB_PORT = 18765;

interface MonitorConfig {
  interval: number;
  rxLimit: number;
  txLimit: number;
  usageLimit: number;
  cooldown: number;
  includeLo: boolean;
}

let currentConfig: MonitorConfig = {
  interval: 1,
  rxLimit: 10240,
  txLimit: 5120,
  usageLimit: 500,
  cooldown: 30,
  includeLo: false,
};

let netmonProc: ChildProcess | null = null;
let netmonLastError = '';

function startNetmon(cfg: MonitorConfig): void {
  if (netmonProc && !netmonProc.killed) {
    netmonProc.kill('SIGINT');
    netmonProc = null;
  }

  const args = [
    path.join(__dirname, 'netmon.py'),
    '--interval',
    String(cfg.interval),
    '--rx-limit',
    String(cfg.rxLimit),
    '--tx-limit',
    String(cfg.txLimit),
    '--usage-limit',
    String(cfg.usageLimit),
    '--cooldown',
    String(cfg.cooldown),
    '--web',
    String(NETMON_WEB_PORT),
    '--csv',
    path.join(__dirname, 'samples.csv'),
    '--events-log',
    path.join(__dirname, 'events.log'),
    '--no-clear',
    '--no-color',
  ];
  if (cfg.includeLo) {
    args.push('--include-lo');
  }

  netmonLastError = '';
  const child = spawn('python3', args, {
    cwd: __dirname,
    stdio: ['ignore', 'ignore', 'pipe'],
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    const msg = chunk.toString('utf-8').trim();
    if (msg) {
      netmonLastError = msg;
    }
  });

  child.on('exit', (code) => {
    if (netmonProc === child) {
      netmonProc = null;
      if (code && code !== 0 && !netmonLastError) {
        netmonLastError = `netmon.py exited with code ${code}`;
      }
    }
  });

  netmonProc = child;
}

const ALLOWED_PROJECT_FILES = [
  'netmon.py',
  'netmon_report.py',
  'tests/test_netmon.py',
  'README.md',
  'pyproject.toml',
  'samples.csv',
  'events.log',
  'report.html',
];

async function createApp(): Promise<void> {
  startNetmon(currentConfig);

  const app = express();
  app.use(express.json());

  app.get('/api/state', async (_req, res) => {
    try {
      const upstream = await fetch(`http://127.0.0.1:${NETMON_WEB_PORT}/api/state`);
      if (!upstream.ok) {
        res.status(502).json({ error: 'Monitor backend unavailable', detail: netmonLastError });
        return;
      }
      const data = await upstream.json();
      res.json({ ...data, config: currentConfig });
    } catch {
      res.status(503).json({
        error: 'Waiting for netmon.py initial sample',
        detail: netmonLastError || null,
        config: currentConfig,
      });
    }
  });

  app.post('/api/config', (req, res) => {
    const body = req.body ?? {};
    const nextConfig: MonitorConfig = {
      interval: Math.max(0.5, Number(body.interval ?? currentConfig.interval) || 1),
      rxLimit: Math.max(0, Number(body.rxLimit ?? currentConfig.rxLimit) || 0),
      txLimit: Math.max(0, Number(body.txLimit ?? currentConfig.txLimit) || 0),
      usageLimit: Math.max(0, Number(body.usageLimit ?? currentConfig.usageLimit) || 0),
      cooldown: Math.max(0, Number(body.cooldown ?? currentConfig.cooldown) || 0),
      includeLo: Boolean(body.includeLo ?? currentConfig.includeLo),
    };
    currentConfig = nextConfig;
    startNetmon(currentConfig);
    res.json({ ok: true, config: currentConfig });
  });

  app.post('/api/alerts/clear', async (_req, res) => {
    try {
      const upstream = await fetch(`http://127.0.0.1:${NETMON_WEB_PORT}/api/alerts/clear`, {
        method: 'POST',
      });
      if (!upstream.ok) {
        res.status(502).json({ error: 'Monitor backend unavailable' });
        return;
      }
      const data = await upstream.json();
      res.json(data);
    } catch {
      res.status(503).json({ error: 'Monitor backend unavailable' });
    }
  });

  app.post('/api/report', (_req, res) => {
    const scriptPath = path.join(__dirname, 'netmon_report.py');
    const csvPath = path.join(__dirname, 'samples.csv');
    const outPath = path.join(__dirname, 'report.html');
    const args = [scriptPath, '-i', csvPath, '-o', outPath];
    if (currentConfig.includeLo) {
      args.push('--include-lo');
    }

    execFile('python3', args, { cwd: __dirname, timeout: 5000 }, (err, stdout, stderr) => {
      if (err) {
        res.status(500).json({ error: stderr || err.message });
        return;
      }
      const html = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf-8') : '';
      res.json({ ok: true, summary: stdout.trim(), html });
    });
  });

  app.get('/api/report/download', (_req, res) => {
    const outPath = path.join(__dirname, 'report.html');
    if (!fs.existsSync(outPath)) {
      res.status(404).send('report.html not generated yet');
      return;
    }
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="report.html"');
    res.sendFile(outPath);
  });

  app.get('/api/files', (_req, res) => {
    const files = ALLOWED_PROJECT_FILES.map((relPath) => {
      const abs = path.join(__dirname, relPath);
      const exists = fs.existsSync(abs);
      const size = exists ? fs.statSync(abs).size : 0;
      return { path: relPath, exists, size };
    });
    res.json({ files });
  });

  app.get('/api/file', (req, res) => {
    const rel = String(req.query.path ?? '');
    if (!ALLOWED_PROJECT_FILES.includes(rel)) {
      res.status(404).json({ error: 'File not found' });
      return;
    }
    const abs = path.join(__dirname, rel);
    if (!fs.existsSync(abs)) {
      res.json({ path: rel, content: '', exists: false });
      return;
    }
    const content = fs.readFileSync(abs, 'utf-8');
    res.json({ path: rel, content, exists: true });
  });

  app.post('/api/tests', (_req, res) => {
    execFile(
      'python3',
      ['-m', 'unittest', 'discover', '-s', 'tests', '-v'],
      { cwd: __dirname, timeout: 10000 },
      (err, stdout, stderr) => {
        res.json({
          ok: !err,
          output: [stdout, stderr].filter(Boolean).join('\n').trim(),
        });
      },
    );
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });

  const cleanup = () => {
    if (netmonProc && !netmonProc.killed) {
      netmonProc.kill('SIGINT');
    }
    server.close(() => process.exit(0));
  };

  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);
}

createApp();
