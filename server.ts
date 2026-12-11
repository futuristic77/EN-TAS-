import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  AgentSessionRecord,
  AuditLogEntry,
  AuthUserProfile,
  ContributionRecord,
  DashboardSnapshot,
  DeviceRecord,
  NetworkSettings,
  ResourceMetricPoint,
  TaskRecord,
  UserRole,
  WalletLedgerEntry,
} from './packages/shared-types/src/index.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PREVIEW_JWT_SECRET =
  process.env.ENTAS_SECRET_KEY &&
  !process.env.ENTAS_SECRET_KEY.startsWith('CHANGE_ME') &&
  process.env.ENTAS_SECRET_KEY.length >= 32
    ? process.env.ENTAS_SECRET_KEY
    : crypto.randomBytes(32).toString('hex');

const CONFIGURED_BOOTSTRAP_TOKEN =
  process.env.ENTAS_BOOTSTRAP_TOKEN &&
  !process.env.ENTAS_BOOTSTRAP_TOKEN.startsWith('CHANGE_ME') &&
  process.env.ENTAS_BOOTSTRAP_TOKEN.length >= 16
    ? process.env.ENTAS_BOOTSTRAP_TOKEN.trim()
    : null;

interface StoredPreviewUser {
  id: string;
  email: string;
  displayName: string;
  passwordHash: string;
  role: UserRole;
  isActive: boolean;
  createdAt: string;
}

interface AuthenticatedRequest extends Request {
  authUser?: StoredPreviewUser;
}

interface InternalState {
  users: StoredPreviewUser[];
  adminBootstrapped: boolean;
  devices: DeviceRecord[];
  metrics: ResourceMetricPoint[];
  tasks: TaskRecord[];
  contributions: ContributionRecord[];
  ledgerEntries: WalletLedgerEntry[];
  sessions: AgentSessionRecord[];
  auditLogs: AuditLogEntry[];
  settings: NetworkSettings;
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derived, expectedBuf);
}

function b64urlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function b64urlDecode(input: string): string {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function createJwtToken(user: StoredPreviewUser): string {
  const now = Math.floor(Date.now() / 1000);
  const header = b64urlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64urlEncode(
    JSON.stringify({
      sub: user.id,
      role: user.role,
      iat: now,
      exp: now + 3600,
    })
  );
  const signingInput = `${header}.${payload}`;
  const sig = b64urlEncode(crypto.createHmac('sha256', PREVIEW_JWT_SECRET).update(signingInput).digest());
  return `${signingInput}.${sig}`;
}

function verifyJwtToken(token: string): { sub: string; role: UserRole } | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expectedSig = b64urlEncode(
    crypto.createHmac('sha256', PREVIEW_JWT_SECRET).update(`${header}.${payload}`).digest()
  );
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(b64urlDecode(payload)) as { sub?: string; role?: UserRole; exp?: number };
    if (!parsed.sub || !parsed.exp || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return { sub: parsed.sub, role: parsed.role ?? 'viewer' };
  } catch {
    return null;
  }
}

function toUserProfile(user: StoredPreviewUser): AuthUserProfile {
  return {
    id: user.id,
    email: user.email,
    display_name: user.displayName,
    role: user.role,
    is_active: user.isActive,
    created_at: user.createdAt,
  };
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
      detail: 'Environnement d’aperçu Foundation 01 initialisé sans exécution de tâches.',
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
    users: [],
    adminBootstrapped: false,
    devices,
    metrics,
    tasks,
    contributions,
    ledgerEntries,
    sessions,
    auditLogs,
    settings,
  };
}

function buildSnapshot(state: InternalState, viewerRole: UserRole): DashboardSnapshot {
  const canViewSecurity = viewerRole === 'admin' || viewerRole === 'operator';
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
      recentAuditLogs: canViewSecurity ? state.auditLogs.slice(0, 6) : [],
    },
    devices: state.devices,
    metrics: state.metrics,
    tasks: state.tasks,
    contributions: state.contributions,
    ledgerEntries: state.ledgerEntries,
    sessions: canViewSecurity ? state.sessions : [],
    auditLogs: canViewSecurity ? state.auditLogs : [],
    settings: state.settings,
    foundationNotices: {
      phase: 'Foundation 01',
      demoDisclaimer:
        'Aperçu de développement uniquement : les machines marquées « Démo » illustrent le modèle de données.',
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

  const requireAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) {
      res.status(401).json({ detail: 'Missing or invalid Bearer token.' });
      return;
    }
    const token = authHeader.slice(7).trim();
    const claims = verifyJwtToken(token);
    if (!claims) {
      res.status(401).json({ detail: 'Invalid or expired access token.' });
      return;
    }
    const user = state.users.find((u) => u.id === claims.sub && u.isActive);
    if (!user) {
      res.status(401).json({ detail: 'User account not found or inactive.' });
      return;
    }
    req.authUser = user;
    next();
  };

  const requireOperatorOrAdmin = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    requireAuth(req, res, () => {
      if (!req.authUser || (req.authUser.role !== 'admin' && req.authUser.role !== 'operator')) {
        res.status(403).json({ detail: 'Operator or administrator role required.' });
        return;
      }
      next();
    });
  };

  app.get('/api/v1/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'EN-TAS Preview API Bridge (Dev Only)',
      version: '0.1.0-foundation-01',
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/v1/auth/bootstrap-status', (_req: Request, res: Response) => {
    res.json({
      admin_bootstrapped: state.adminBootstrapped,
      http_bootstrap_configured: CONFIGURED_BOOTSTRAP_TOKEN !== null,
      preview_claim_open:
        !state.adminBootstrapped &&
        CONFIGURED_BOOTSTRAP_TOKEN === null &&
        process.env.NODE_ENV !== 'production',
    });
  });

  app.post('/api/v1/auth/bootstrap-admin', (req: Request, res: Response) => {
    if (state.adminBootstrapped) {
      res.status(403).json({ detail: 'Primary administrator has already been bootstrapped.' });
      return;
    }

    const headerToken = typeof req.headers['x-bootstrap-token'] === 'string' ? req.headers['x-bootstrap-token'] : '';
    const body = req.body as { email?: string; display_name?: string; password?: string; bootstrap_token?: string };
    const providedToken = (headerToken || body.bootstrap_token || '').trim();

    if (CONFIGURED_BOOTSTRAP_TOKEN !== null) {
      const a = Buffer.from(providedToken);
      const b = Buffer.from(CONFIGURED_BOOTSTRAP_TOKEN);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(403).json({ detail: 'Invalid bootstrap token.' });
        return;
      }
    } else if (process.env.NODE_ENV === 'production') {
      res.status(503).json({ detail: 'HTTP admin bootstrap disabled without ENTAS_BOOTSTRAP_TOKEN.' });
      return;
    }

    const email = (body.email || '').trim().toLowerCase();
    const displayName = (body.display_name || '').trim();
    const password = body.password || '';
    if (!email.includes('@') || displayName.length < 2 || password.length < 12) {
      res.status(400).json({ detail: 'Email valide, nom (>=2) et mot de passe (>=12) requis.' });
      return;
    }
    if (state.users.some((u) => u.email === email)) {
      res.status(400).json({ detail: 'Email is already registered.' });
      return;
    }

    const user: StoredPreviewUser = {
      id: crypto.randomUUID(),
      email,
      displayName,
      passwordHash: hashPasswordScrypt(password),
      role: 'admin',
      isActive: true,
      createdAt: new Date().toISOString(),
    };
    state.users.push(user);
    state.adminBootstrapped = true;

    state.auditLogs.unshift({
      id: crypto.randomUUID(),
      actorType: 'user',
      actorLabel: user.email,
      action: 'admin.bootstrapped',
      targetResource: `user:${user.id}`,
      severity: 'security',
      createdAt: new Date().toISOString(),
      detail: 'Compte administrateur initialisé.',
      origin: 'live_agent',
    });

    res.status(201).json({
      access_token: createJwtToken(user),
      token_type: 'bearer',
      user: toUserProfile(user),
    });
  });

  app.post('/api/v1/auth/register', (req: Request, res: Response) => {
    const body = req.body as { email?: string; display_name?: string; password?: string; role?: string };
    if (body.role === 'admin' || body.role === 'operator') {
      res.status(403).json({
        detail: 'Privileged roles (admin, operator) cannot be assigned via public registration.',
      });
      return;
    }
    const email = (body.email || '').trim().toLowerCase();
    const displayName = (body.display_name || '').trim();
    const password = body.password || '';
    if (!email.includes('@') || displayName.length < 2 || password.length < 8) {
      res.status(400).json({ detail: 'Email valide, nom (>=2) et mot de passe (>=8) requis.' });
      return;
    }
    if (state.users.some((u) => u.email === email)) {
      res.status(400).json({ detail: 'Email is already registered.' });
      return;
    }
    const role: UserRole = body.role === 'viewer' ? 'viewer' : 'contributor';
    const user: StoredPreviewUser = {
      id: crypto.randomUUID(),
      email,
      displayName,
      passwordHash: hashPasswordScrypt(password),
      role,
      isActive: true,
      createdAt: new Date().toISOString(),
    };
    state.users.push(user);

    res.status(201).json({
      access_token: createJwtToken(user),
      token_type: 'bearer',
      user: toUserProfile(user),
    });
  });

  app.post('/api/v1/auth/login', (req: Request, res: Response) => {
    const body = req.body as { email?: string; password?: string };
    const email = (body.email || '').trim().toLowerCase();
    const password = body.password || '';
    const user = state.users.find((u) => u.email === email);
    if (!user || !user.isActive || !verifyPasswordScrypt(password, user.passwordHash)) {
      res.status(401).json({ detail: 'Invalid email or password.' });
      return;
    }
    res.json({
      access_token: createJwtToken(user),
      token_type: 'bearer',
      user: toUserProfile(user),
    });
  });

  app.get('/api/v1/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json(toUserProfile(req.authUser!));
  });

  app.get('/api/v1/dashboard', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json(buildSnapshot(state, req.authUser!.role));
  });

  app.post('/api/v1/devices/:deviceId/revoke', requireOperatorOrAdmin, (req: AuthenticatedRequest, res: Response) => {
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
      actorLabel: req.authUser!.email,
      action: 'device.sessions_revoked',
      targetResource: `device:${device.id}`,
      severity: 'security',
      createdAt: nowIso,
      detail: `${revokedCount} session(s) d’agent révoquée(s) pour ${device.displayName}.`,
      origin: device.origin,
    });

    res.json({ deviceId, revokedCount, snapshot: buildSnapshot(state, req.authUser!.role) });
  });

  app.post('/api/v1/devices/:deviceId/toggle-pause', requireOperatorOrAdmin, (req: AuthenticatedRequest, res: Response) => {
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
      actorLabel: req.authUser!.email,
      action: device.status === 'paused' ? 'device.paused' : 'device.resumed',
      targetResource: `device:${device.id}`,
      severity: 'info',
      createdAt: nowIso,
      detail: `État modifié vers ${device.status} (${device.permissionMode}).`,
      origin: device.origin,
    });

    res.json({ device, snapshot: buildSnapshot(state, req.authUser!.role) });
  });

  app.post('/api/v1/demo/clear', requireOperatorOrAdmin, (req: AuthenticatedRequest, res: Response) => {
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
      actorLabel: req.authUser!.email,
      action: 'demo.cleared',
      targetResource: 'cluster:en-tas',
      severity: 'info',
      createdAt: new Date().toISOString(),
      detail: 'Données de démonstration retirées.',
      origin: 'live_agent',
    });

    res.json(buildSnapshot(state, req.authUser!.role));
  });

  app.post('/api/v1/demo/restore', requireOperatorOrAdmin, (req: AuthenticatedRequest, res: Response) => {
    const fresh = createInitialState();
    state.devices = fresh.devices;
    state.metrics = fresh.metrics;
    state.tasks = fresh.tasks;
    state.contributions = fresh.contributions;
    state.ledgerEntries = fresh.ledgerEntries;
    state.sessions = fresh.sessions;
    state.auditLogs = fresh.auditLogs;
    res.json(buildSnapshot(state, req.authUser!.role));
  });

  app.put('/api/v1/settings', requireOperatorOrAdmin, (req: AuthenticatedRequest, res: Response) => {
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
      actorLabel: req.authUser!.email,
      action: 'settings.updated',
      targetResource: 'settings:network',
      severity: 'info',
      createdAt: new Date().toISOString(),
      detail: `Plafonds par défaut mis à jour (${state.settings.defaultMaxCpuPercent}% CPU / ${state.settings.defaultMaxRamPercent}% RAM / ${state.settings.defaultMaxGpuPercent}% GPU).`,
      origin: 'live_agent',
    });

    res.json(buildSnapshot(state, req.authUser!.role));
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
    console.log(`EN-TAS Preview & API server (Dev Only) listening on http://0.0.0.0:${port}`);
  });
}

startServer();
