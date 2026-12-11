/**
 * EN-TAS Shared Domain Contracts (Foundation 01)
 *
 * Canonical TypeScript interfaces mirroring services/api/app/schemas and
 * infrastructure/database/schema.sql.
 */

export type UserRole = 'admin' | 'operator' | 'contributor' | 'viewer';

export type DeviceStatus = 'online' | 'offline' | 'paused' | 'revoked';

export type AgentPermissionMode = 'diagnostic_only' | 'connected_idle' | 'suspended';

export type TaskStatus = 'draft' | 'queued' | 'assigned' | 'cancelled' | 'completed' | 'failed';

export type TaskType =
  | 'diagnostic_probe'
  | 'gpu_compute_planned'
  | 'ai_inference_planned'
  | 'render_3d_planned'
  | 'data_processing_planned';

export type DataOrigin = 'demo' | 'live_agent' | 'local_diagnostic';

export interface UserSummary {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  isActive: boolean;
  createdAt: string;
}

export interface AuthUserProfile {
  id: string;
  email: string;
  display_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: 'bearer';
  user: AuthUserProfile;
}

export interface BootstrapStatusResponse {
  admin_bootstrapped: boolean;
  http_bootstrap_configured: boolean;
  preview_claim_open?: boolean;
}

export interface GpuInfo {
  index: number;
  name: string;
  vendor: string;
  vramMb: number | null;
  driverVersion: string | null;
  verified: boolean;
}

export interface HardwareInventory {
  id: string;
  deviceId: string;
  cpuModel: string;
  cpuArchitecture: string;
  cpuCoresPhysical: number | null;
  cpuThreadsLogical: number;
  ramTotalMb: number;
  ramAvailableMb: number | null;
  gpus: GpuInfo[];
  osName: string;
  osVersion: string;
  allowedCpuPercent: number;
  allowedRamPercent: number;
  allowedGpuPercent: number;
  verifiedAt: string;
}

export interface DeviceRecord {
  id: string;
  deviceFingerprint: string;
  hostname: string;
  displayName: string;
  ownerId: string | null;
  osFamily: 'linux' | 'windows' | 'macos' | 'other';
  osVersion: string;
  status: DeviceStatus;
  agentVersion: string;
  permissionMode: AgentPermissionMode;
  lastHeartbeatAt: string | null;
  uptimeSeconds: number;
  origin: DataOrigin;
  hardware: HardwareInventory | null;
}

export interface ResourceMetricPoint {
  id: string;
  deviceId: string;
  recordedAt: string;
  cpuUsagePercent: number;
  ramUsagePercent: number;
  gpuUsagePercent: number | null;
  temperatureCelsius: number | null;
  origin: DataOrigin;
}

export interface AgentSessionRecord {
  id: string;
  deviceId: string;
  tokenPrefix: string;
  issuedAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastIpHash: string | null;
  isActive: boolean;
}

export interface TaskRecord {
  id: string;
  taskCode: string;
  taskType: TaskType;
  status: TaskStatus;
  createdAt: string;
  assignedDeviceId: string | null;
  assignedDeviceName: string | null;
  durationSeconds: number | null;
  note: string;
  origin: DataOrigin;
}

export interface ContributionRecord {
  id: string;
  deviceId: string;
  deviceName: string;
  periodStart: string;
  periodEnd: string;
  uptimeMinutes: number;
  authorizedCpuPercent: number;
  authorizedRamPercent: number;
  authorizedGpuPercent: number;
  status: 'recorded_demo' | 'awaiting_phase_02';
  origin: DataOrigin;
}

export interface WalletLedgerEntry {
  id: string;
  userId: string | null;
  deviceId: string | null;
  entryType: 'placeholder_accrual' | 'commission_preview' | 'payout_disabled';
  amountDisplay: string;
  currencyCode: string;
  createdAt: string;
  description: string;
  isRealFinancialValue: false;
}

export interface AuditLogEntry {
  id: string;
  actorType: 'system' | 'user' | 'agent';
  actorLabel: string;
  action: string;
  targetResource: string;
  severity: 'info' | 'warning' | 'security';
  createdAt: string;
  detail: string;
  origin: DataOrigin;
}

export interface NetworkOverview {
  registeredDevices: number;
  connectedDevices: number;
  offlineDevices: number;
  totalCpuThreads: number;
  totalRamGb: number;
  detectedGpus: number;
  totalVramGb: number;
  networkState: 'foundation_standby' | 'degraded' | 'local_only';
  demoModeActive: boolean;
  recentAuditLogs: AuditLogEntry[];
}

export interface LocalDiagnosticReport {
  agentVersion: string;
  agentFingerprint: string;
  mode: 'local_diagnostic';
  collectedAt: string;
  osName: string;
  osRelease: string;
  osFamily: 'linux' | 'windows' | 'macos' | 'other';
  hostname: string;
  cpuModel: string;
  cpuArchitecture: string;
  cpuCoresPhysical: number | null;
  cpuThreadsLogical: number;
  ramTotalMb: number;
  ramAvailableMb: number | null;
  gpus: GpuInfo[];
  limits: {
    maxCpuPercent: number;
    maxRamPercent: number;
    maxGpuPercent: number;
    emergencyStopArmed: boolean;
  };
  privacyGuarantees: string[];
}

export interface NetworkSettings {
  networkName: string;
  slogan: string;
  heartbeatIntervalSeconds: number;
  staleDeviceTimeoutSeconds: number;
  requireExplicitConsent: boolean;
  allowTaskDispatch: false;
  allowPayouts: false;
  defaultMaxCpuPercent: number;
  defaultMaxRamPercent: number;
  defaultMaxGpuPercent: number;
}

export interface DashboardSnapshot {
  overview: NetworkOverview;
  devices: DeviceRecord[];
  metrics: ResourceMetricPoint[];
  tasks: TaskRecord[];
  contributions: ContributionRecord[];
  ledgerEntries: WalletLedgerEntry[];
  sessions: AgentSessionRecord[];
  auditLogs: AuditLogEntry[];
  settings: NetworkSettings;
  foundationNotices: {
    phase: 'Foundation 01';
    demoDisclaimer: string;
    tasksDisclaimer: string;
    earningsDisclaimer: string;
  };
}
