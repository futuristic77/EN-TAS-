import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  AgentSessionRecord,
  AuditLogEntry,
  ContributionRecord,
  DashboardSnapshot,
  DeviceRecord,
  LocalDiagnosticReport,
  NetworkSettings,
  ResourceMetricPoint,
  TaskRecord,
  WalletLedgerEntry,
} from './packages/shared-types/src/index.ts';

dotenv.config();

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

interface InternalState {
  devices: DeviceRecord[];
  metrics: ResourceMetricPoint[];
  tasks: TaskRecord[];
  contributions: ContributionRecord[];
  ledgerEntries: WalletLedgerEntry[];
  sessions: AgentSessionRecord[];
  tokenToSessionId: Map<string, string>;
  auditLogs: AuditLogEntry[];
  settings: NetworkSettings;
}

function createInitialState(): InternalState {
  const now = Date.now();
  const iso = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();

  const devices: DeviceRecord[] = [
    {
      id: 'demo-dev-abj-01',
      deviceFingerprint: 'entas-fp-demo-abidjan-lab-01',
      hostname: 'abj-campus-node-01',
      displayName: 'Abidjan Lab Workstation 01 (Démo)',
      ownerId: 'demo-user-01',
      osFamily: 'linux',
      osVersion: 'Ubuntu 24.04 LTS',
      status: 'online',
      agentVersion: '0.1.0',
      permissionMode: 'connected_idle',
      lastHeartbeatAt: iso(1),
      uptimeSeconds: 14_820,
      origin: 'demo',
      hardware: {
        id: 'demo-hw-01',
        deviceId: 'demo-dev-abj-01',
        cpuModel: 'AMD Ryzen 7 5700X',
        cpuArchitecture: 'x86_64',
        cpuCoresPhysical: 8,
        cpuThreadsLogical: 16,
        ramTotalMb: 32_768,
        ramAvailableMb: 22_400,
        gpus: [
          {
            index: 0,
            name: 'NVIDIA GeForce RTX 3060',
            vendor: 'NVIDIA',
            vramMb: 12_288,
            driverVersion: '550.54',
            verified: true,
          },
        ],
        osName: 'Linux',
        osVersion: '6.8.0',
        allowedCpuPercent: 50,
        allowedRamPercent: 50,
        allowedGpuPercent: 60,
        verifiedAt: iso(5),
      },
    },
    {
      id: 'demo-dev-abj-02',
      deviceFingerprint: 'entas-fp-demo-yopougon-cyber-02',
      hostname: 'cyber-station-04',
      displayName: 'Station Cybercafé 04 (Démo)',
      ownerId: 'demo-user-02',
      osFamily: 'windows',
      osVersion: 'Windows 11 Pro 23H2',
      status: 'online',
      agentVersion: '0.1.0',
      permissionMode: 'connected_idle',
      lastHeartbeatAt: iso(2),
      uptimeSeconds: 7_340,
      origin: 'demo',
      hardware: {
        id: 'demo-hw-02',
        deviceId: 'demo-dev-abj-02',
        cpuModel: 'Intel Core i5-12400F',
        cpuArchitecture: 'AMD64',
        cpuCoresPhysical: 6,
        cpuThreadsLogical: 12,
        ramTotalMb: 16_384,
        ramAvailableMb: 9_800,
        gpus: [
          {
            index: 0,
            name: 'NVIDIA GeForce GTX 1660 Super',
            vendor: 'NVIDIA',
            vramMb: 6_144,
            driverVersion: '546.33',
            verified: true,
          },
        ],
        osName: 'Windows',
        osVersion: '10.0.22631',
        allowedCpuPercent: 40,
        allowedRamPercent: 45,
        allowedGpuPercent: 50,
        verifiedAt: iso(8),
      },
    },
    {
      id: 'demo-dev-dkr-03',
      deviceFingerprint: 'entas-fp-demo-student-laptop-03',
      hostname: 'etudiant-laptop-03',
      displayName: 'Laptop Étudiant 03 (Démo)',
      ownerId: 'demo-user-03',
      osFamily: 'linux',
      osVersion: 'Debian 12 Bookworm',
      status: 'offline',
      agentVersion: '0.1.0',
      permissionMode: 'diagnostic_only',
      lastHeartbeatAt: iso(95),
      uptimeSeconds: 0,
      origin: 'demo',
      hardware: {
        id: 'demo-hw-03',
        deviceId: 'demo-dev-dkr-03',
        cpuModel: 'Intel Core i5-1135G7',
        cpuArchitecture: 'x86_64',
        cpuCoresPhysical: 4,
        cpuThreadsLogical: 8,
        ramTotalMb: 16_384,
        ramAvailableMb: 10_200,
        gpus: [],
        osName: 'Linux',
        osVersion: '6.1.0',
        allowedCpuPercent: 30,
        allowedRamPercent: 40,
        allowedGpuPercent: 0,
        verifiedAt: iso(95),
      },
    },
  ];

  const metrics: ResourceMetricPoint[] = [
    {
      id: 'demo-met-01',
      deviceId: 'demo-dev-abj-01',
      recordedAt: iso(1),
      cpuUsagePercent: 18.4,
      ramUsagePercent: 31.6,
      gpuUsagePercent: 4.0,
      temperatureCelsius: 48.0,
      origin: 'demo',
    },
    {
      id: 'demo-met-02',
      deviceId: 'demo-dev-abj-02',
      recordedAt: iso(2),
      cpuUsagePercent: 26.2,
      ramUsagePercent: 40.1,
      gpuUsagePercent: 6.5,
      temperatureCelsius: 52.0,
      origin: 'demo',
    },
  ];

  const tasks: TaskRecord[] = [
    {
      id: 'demo-task-01',
      taskCode: 'TASK-F01-0001',
      taskType: 'diagnostic_probe',
      status: 'draft',
      createdAt: iso(180),
      assignedDeviceId: null,
      assignedDeviceName: null,
      durationSeconds: null,
      note: 'Modèle préparatoire Foundation 01 — aucune exécution distante active.',
      origin: 'demo',
    },
    {
      id: 'demo-task-02',
      taskCode: 'TASK-F01-0002',
      taskType: 'gpu_compute_planned',
      status: 'cancelled',
      createdAt: iso(120),
      assignedDeviceId: 'demo-dev-abj-01',
      assignedDeviceName: 'Abidjan Lab Workstation 01 (Démo)',
      durationSeconds: null,
      note: 'Schéma de file d’attente futur (Phase 02+ uniquement).',
      origin: 'demo',
    },
  ];

  const contributions: ContributionRecord[] = [
    {
      id: 'demo-contrib-01',
      deviceId: 'demo-dev-abj-01',
      deviceName: 'Abidjan Lab Workstation 01 (Démo)',
      periodStart: iso(240),
      periodEnd: iso(1),
      uptimeMinutes: 239,
      authorizedCpuPercent: 50,
      authorizedRamPercent: 50,
      authorizedGpuPercent: 60,
      status: 'recorded_demo',
      origin: 'demo',
    },
    {
      id: 'demo-contrib-02',
      deviceId: 'demo-dev-abj-02',
      deviceName: 'Station Cybercafé 04 (Démo)',
      periodStart: iso(140),
      periodEnd: iso(2),
      uptimeMinutes: 122,
      authorizedCpuPercent: 40,
      authorizedRamPercent: 45,
      authorizedGpuPercent: 50,
      status: 'recorded_demo',
      origin: 'demo',
    },
  ];

  const ledgerEntries: WalletLedgerEntry[] = [
    {
      id: 'demo-ledger-01',
      userId: 'demo-user-01',
      deviceId: 'demo-dev-abj-01',
      entryType: 'payout_disabled',
      amountDisplay: '0,00',
      currencyCode: 'NONE',
      createdAt: iso(30),
      description: 'Structure comptable préparée (Foundation 01). Paiements et gains désactivés.',
      isRealFinancialValue: false,
    },
  ];

  const sessions: AgentSessionRecord[] = [
    {
      id: 'demo-sess-01',
      deviceId: 'demo-dev-abj-01',
      tokenPrefix: 'entas_ag_demo1',
      issuedAt: iso(240),
      expiresAt: null,
      revokedAt: null,
      lastIpHash: '8a3f91c4e20b11d0',
      isActive: true,
    },
    {
      id: 'demo-sess-02',
      deviceId: 'demo-dev-abj-02',
      tokenPrefix: 'entas_ag_demo2',
      issuedAt: iso(140),
      expiresAt: null,
      revokedAt: null,
      lastIpHash: '3d91b7c2f018e4aa',
      isActive: true,
    },
  ];

  const auditLogs: AuditLogEntry[] = [
    {
      id: 'demo-audit-01',
      actorType: 'system',
      actorLabel: 'foundation-init',
      action: 'network.standby_initialized',
      targetResource: 'cluster:en-tas',
      severity: 'info',
      createdAt: iso(180),
      detail: 'Environnement de démonstration Foundation 01 initialisé sans exécution de tâches.',
      origin: 'demo',
    },
    {
      id: 'demo-audit-02',
      actorType: 'agent',
      actorLabel: 'Abidjan Lab Workstation 01 (Démo)',
      action: 'device.heartbeat_received',
      targetResource: 'device:demo-dev-abj-01',
      severity: 'info',
      createdAt: iso(1),
      detail: 'Télémétrie de veille enregistrée (mode connected_idle).',
      origin: 'demo',
    },
  ];

  const settings: NetworkSettings = {
    networkName: 'EN-TAS — Distributed Computing Network',
    slogan: 'La puissance du collectif.',
    heartbeatIntervalSeconds: 30,
    staleDeviceTimeoutSeconds: 120,
    requireExplicitConsent: true,
    allowTaskDispatch: false,
    allowPayouts: false,
    defaultMaxCpuPercent: 50,
    defaultMaxRamPercent: 50,
    defaultMaxGpuPercent: 50,
  };

  return {
    devices,
    metrics,
    tasks,
    contributions,
    ledgerEntries,
    sessions,
    tokenToSessionId: new Map(),
    auditLogs,
    settings,
  };
}

function buildSnapshot(state: InternalState): DashboardSnapshot {
  const connected = state.devices.filter((d) => d.status === 'online').length;
  const offline = state.devices.filter((d) => d.status !== 'online').length;
  let totalCpuThreads = 0;
  let totalRamMb = 0;
  let detectedGpus = 0;
  let totalVramMb = 0;

  for (const device of state.devices) {
    if (device.hardware) {
      totalCpuThreads += device.hardware.cpuThreadsLogical;
      totalRamMb += device.hardware.ramTotalMb;
      for (const gpu of device.hardware.gpus) {
        detectedGpus += 1;
        if (typeof gpu.vramMb === 'number') {
          totalVramMb += gpu.vramMb;
        }
      }
    }
  }

  const demoModeActive = state.devices.some((d) => d.origin === 'demo');

  return {
    overview: {
      registeredDevices: state.devices.length,
      connectedDevices: connected,
      offlineDevices: offline,
      totalCpuThreads,
      totalRamGb: Number((totalRamMb / 1024).toFixed(1)),
      detectedGpus,
      totalVramGb: Number((totalVramMb / 1024).toFixed(1)),
      networkState: state.devices.length > 0 ? 'foundation_standby' : 'local_only',
      demoModeActive,
      recentAuditLogs: state.auditLogs.slice(0, 6),
    },
    devices: state.devices,
    metrics: state.metrics,
    tasks: state.tasks,
    contributions: state.contributions,
    ledgerEntries: state.ledgerEntries,
    sessions: state.sessions,
    auditLogs: state.auditLogs,
    settings: state.settings,
    foundationNotices: {
      phase: 'Foundation 01',
      demoDisclaimer:
        'Les machines préchargées marquées « Démo » illustrent le modèle de données. Exécutez un diagnostic local ou connectez un agent réel pour observer des données vérifiées.',
      tasksDisclaimer:
        'Aucune exécution de tâche client réelle n’est active dans Foundation 01. Cette vue prépare les contrats d’ordonnancement.',
      earningsDisclaimer:
        'Les paiements, retraits et gains financiers ne sont pas encore disponibles. Aucun solde réel n’est calculé.',
    },
  };
}

async function startServer() {
  const app = express();
  const port = Number(process.env.PORT || 3000);
  const state = createInitialState();

  app.use(express.json({ limit: '1mb' }));

  app.get('/api/v1/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'EN-TAS Preview API Bridge',
      version: '0.1.0-foundation-01',
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/v1/dashboard', (_req: Request, res: Response) => {
    res.json(buildSnapshot(state));
  });

  app.post('/api/v1/local-diagnostic', async (_req: Request, res: Response) => {
    try {
      const agentPath = path.resolve(__dirname, 'agents/desktop/src/main.py');
      const { stdout } = await execFileAsync('python3', [agentPath, '--diagnostic', '--json'], {
        timeout: 8000,
      });
      const report = JSON.parse(stdout) as LocalDiagnosticReport;

      state.auditLogs.unshift({
        id: crypto.randomUUID(),
        actorType: 'agent',
        actorLabel: report.hostname,
        action: 'agent.local_diagnostic_executed',
        targetResource: report.agentFingerprint,
        severity: 'info',
        createdAt: new Date().toISOString(),
        detail: `Diagnostic local Python exécuté (${report.cpuThreadsLogical} threads, ${report.ramTotalMb} MB RAM, ${report.gpus.length} GPU).`,
        origin: 'local_diagnostic',
      });

      res.json(report);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Erreur lors du diagnostic Python local.';
      res.status(500).json({ detail: message });
    }
  });

  app.post('/api/v1/devices/register-local', async (_req: Request, res: Response) => {
    try {
      const agentPath = path.resolve(__dirname, 'agents/desktop/src/main.py');
      const { stdout } = await execFileAsync('python3', [agentPath, '--diagnostic', '--json'], {
        timeout: 8000,
      });
      const report = JSON.parse(stdout) as LocalDiagnosticReport;
      const nowIso = new Date().toISOString();

      let device = state.devices.find((d) => d.deviceFingerprint === report.agentFingerprint);
      if (!device) {
        const deviceId = `local-${crypto.randomUUID().slice(0, 8)}`;
        device = {
          id: deviceId,
          deviceFingerprint: report.agentFingerprint,
          hostname: report.hostname,
          displayName: `${report.hostname} (Hôte Local)`,
          ownerId: 'local-operator',
          osFamily: report.osFamily,
          osVersion: `${report.osName} ${report.osRelease}`.trim(),
          status: 'online',
          agentVersion: report.agentVersion,
          permissionMode: 'connected_idle',
          lastHeartbeatAt: nowIso,
          uptimeSeconds: 1,
          origin: 'local_diagnostic',
          hardware: {
            id: `hw-${deviceId}`,
            deviceId,
            cpuModel: report.cpuModel,
            cpuArchitecture: report.cpuArchitecture,
            cpuCoresPhysical: report.cpuCoresPhysical,
            cpuThreadsLogical: report.cpuThreadsLogical,
            ramTotalMb: report.ramTotalMb,
            ramAvailableMb: report.ramAvailableMb,
            gpus: report.gpus,
            osName: report.osName,
            osVersion: report.osRelease,
            allowedCpuPercent: state.settings.defaultMaxCpuPercent,
            allowedRamPercent: state.settings.defaultMaxRamPercent,
            allowedGpuPercent: state.settings.defaultMaxGpuPercent,
            verifiedAt: nowIso,
          },
        };
        state.devices.unshift(device);
      } else {
        device.status = 'online';
        device.permissionMode = 'connected_idle';
        device.lastHeartbeatAt = nowIso;
      }

      const rawToken = `entas_ag_${crypto.randomBytes(18).toString('hex')}`;
      const sessionId = `sess-${crypto.randomUUID().slice(0, 8)}`;
      const session: AgentSessionRecord = {
        id: sessionId,
        deviceId: device.id,
        tokenPrefix: rawToken.slice(0, 14),
        issuedAt: nowIso,
        expiresAt: null,
        revokedAt: null,
        lastIpHash: crypto.createHash('sha256').update('127.0.0.1').digest('hex').slice(0, 16),
        isActive: true,
      };
      state.sessions.unshift(session);
      state.tokenToSessionId.set(rawToken, sessionId);

      state.auditLogs.unshift({
        id: crypto.randomUUID(),
        actorType: 'user',
        actorLabel: 'operator',
        action: 'device.registered_from_local_probe',
        targetResource: `device:${device.id}`,
        severity: 'info',
        createdAt: nowIso,
        detail: `Machine locale enregistrée avec consentement explicite (${session.tokenPrefix}).`,
        origin: 'local_diagnostic',
      });

      res.status(201).json({
        device,
        session,
        snapshot: buildSnapshot(state),
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Échec de l’enregistrement local.';
      res.status(500).json({ detail: message });
    }
  });

  app.post('/api/v1/devices/:deviceId/revoke', (req: Request, res: Response) => {
    const { deviceId } = req.params;
    const device = state.devices.find((d) => d.id === deviceId);
    if (!device) {
      res.status(404).json({ detail: 'Machine introuvable.' });
      return;
    }
    const nowIso = new Date().toISOString();
    let revokedCount = 0;
    for (const session of state.sessions) {
      if (session.deviceId === deviceId && session.isActive) {
        session.isActive = false;
        session.revokedAt = nowIso;
        revokedCount += 1;
      }
    }
    device.status = 'revoked';
    device.permissionMode = 'suspended';

    state.auditLogs.unshift({
      id: crypto.randomUUID(),
      actorType: 'user',
      actorLabel: 'operator',
      action: 'device.sessions_revoked',
      targetResource: `device:${device.id}`,
      severity: 'security',
      createdAt: nowIso,
      detail: `${revokedCount} session(s) d’agent révoquée(s) pour ${device.displayName}.`,
      origin: device.origin,
    });

    res.json({ deviceId, revokedCount, snapshot: buildSnapshot(state) });
  });

  app.post('/api/v1/devices/:deviceId/toggle-pause', (req: Request, res: Response) => {
    const { deviceId } = req.params;
    const device = state.devices.find((d) => d.id === deviceId);
    if (!device) {
      res.status(404).json({ detail: 'Machine introuvable.' });
      return;
    }
    if (device.status === 'revoked') {
      res.status(409).json({ detail: 'Machine révoquée : un nouvel enregistrement avec consentement est requis.' });
      return;
    }

    const nowIso = new Date().toISOString();
    if (device.status === 'online') {
      device.status = 'paused';
      device.permissionMode = 'suspended';
    } else {
      device.status = 'online';
      device.permissionMode = 'connected_idle';
      device.lastHeartbeatAt = nowIso;
    }

    state.auditLogs.unshift({
      id: crypto.randomUUID(),
      actorType: 'user',
      actorLabel: 'operator',
      action: device.status === 'paused' ? 'device.paused' : 'device.resumed',
      targetResource: `device:${device.id}`,
      severity: 'info',
      createdAt: nowIso,
      detail: `État modifié vers ${device.status} (${device.permissionMode}).`,
      origin: device.origin,
    });

    res.json({ device, snapshot: buildSnapshot(state) });
  });

  app.post('/api/v1/demo/clear', (_req: Request, res: Response) => {
    state.devices = state.devices.filter((d) => d.origin !== 'demo');
    state.metrics = state.metrics.filter((m) => m.origin !== 'demo');
    state.tasks = state.tasks.filter((t) => t.origin !== 'demo');
    state.contributions = state.contributions.filter((c) => c.origin !== 'demo');
    state.auditLogs = state.auditLogs.filter((a) => a.origin !== 'demo');
    state.sessions = state.sessions.filter((s) => state.devices.some((d) => d.id === s.deviceId));
    state.ledgerEntries = [];

    state.auditLogs.unshift({
      id: crypto.randomUUID(),
      actorType: 'user',
      actorLabel: 'operator',
      action: 'demo.cleared',
      targetResource: 'cluster:en-tas',
      severity: 'info',
      createdAt: new Date().toISOString(),
      detail: 'Données de démonstration retirées. Seules les machines locales/réelles restent affichées.',
      origin: 'local_diagnostic',
    });

    res.json(buildSnapshot(state));
  });

  app.post('/api/v1/demo/restore', (_req: Request, res: Response) => {
    const fresh = createInitialState();
    state.devices = fresh.devices;
    state.metrics = fresh.metrics;
    state.tasks = fresh.tasks;
    state.contributions = fresh.contributions;
    state.ledgerEntries = fresh.ledgerEntries;
    state.sessions = fresh.sessions;
    state.auditLogs = fresh.auditLogs;
    res.json(buildSnapshot(state));
  });

  app.put('/api/v1/settings', (req: Request, res: Response) => {
    const body = req.body as Partial<NetworkSettings>;
    if (typeof body.heartbeatIntervalSeconds === 'number') {
      state.settings.heartbeatIntervalSeconds = Math.max(15, Math.min(300, Math.round(body.heartbeatIntervalSeconds)));
    }
    if (typeof body.staleDeviceTimeoutSeconds === 'number') {
      state.settings.staleDeviceTimeoutSeconds = Math.max(
        30,
        Math.min(600, Math.round(body.staleDeviceTimeoutSeconds))
      );
    }
    if (typeof body.defaultMaxCpuPercent === 'number') {
      state.settings.defaultMaxCpuPercent = Math.max(10, Math.min(90, Math.round(body.defaultMaxCpuPercent)));
    }
    if (typeof body.defaultMaxRamPercent === 'number') {
      state.settings.defaultMaxRamPercent = Math.max(10, Math.min(90, Math.round(body.defaultMaxRamPercent)));
    }
    if (typeof body.defaultMaxGpuPercent === 'number') {
      state.settings.defaultMaxGpuPercent = Math.max(0, Math.min(90, Math.round(body.defaultMaxGpuPercent)));
    }
    if (typeof body.requireExplicitConsent === 'boolean') {
      state.settings.requireExplicitConsent = body.requireExplicitConsent;
    }

    state.auditLogs.unshift({
      id: crypto.randomUUID(),
      actorType: 'user',
      actorLabel: 'operator',
      action: 'settings.updated',
      targetResource: 'settings:network',
      severity: 'info',
      createdAt: new Date().toISOString(),
      detail: `Plafonds par défaut mis à jour (${state.settings.defaultMaxCpuPercent}% CPU / ${state.settings.defaultMaxRamPercent}% RAM / ${state.settings.defaultMaxGpuPercent}% GPU).`,
      origin: 'local_diagnostic',
    });

    res.json(buildSnapshot(state));
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`EN-TAS Preview & API server listening on http://0.0.0.0:${port}`);
  });
}

startServer();
