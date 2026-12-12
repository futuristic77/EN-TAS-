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

// --- Foundation 02 Contracts: Isolation, Ed25519 Trust Registry & Benchmarks ---

export type SandboxBackendId =
  | 'docker_rootless'
  | 'gvisor_runsc'
  | 'bubblewrap'
  | 'firecracker'
  | 'windows_hyperv_docker'
  | 'windows_job_sandbox'
  | 'unsupported_os';

export interface SandboxBackendCapability {
  backend_id: SandboxBackendId;
  display_name: string;
  target_os: string;
  supported_on_current_os: boolean;
  available_locally: boolean;
  isolation_strength: string;
  enforces_no_network: boolean;
  enforces_no_host_mounts: boolean;
  enforces_resource_limits: boolean;
  reason: string;
}

export interface SandboxCapabilityReport {
  osFamily: 'linux' | 'windows' | 'macos' | 'other';
  architecture: string;
  hostFallbackAllowed: false;
  recommendedBackend: SandboxBackendId | null;
  isolationAvailable: boolean;
  backends: SandboxBackendCapability[];
}

export type TrustKeyStatus = 'active' | 'grace_rotated' | 'revoked';

export interface TrustPublicKeyRecord {
  key_id: string;
  algorithm: 'Ed25519';
  public_key_b64: string;
  status: TrustKeyStatus;
  activated_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
}

export interface SignedDemoEnvelope {
  protocol_version: 'entas-ed25519-v1';
  algorithm: 'Ed25519';
  task_id: string;
  task_type: 'sandbox_demo_probe' | 'hardware_verification_demo';
  key_id: string;
  issued_at: string;
  expires_at: string;
  nonce: string;
  payload_sha256: string;
  payload: Record<string, unknown>;
  execution_requires_sandbox: true;
  dispatch_enabled: false;
  signature_b64: string;
}

export type BenchmarkLevel = 'light_diagnostic' | 'deep_benchmark';

export interface DeviceBenchmarkRecord {
  id: string;
  device_id: string;
  benchmark_level: BenchmarkLevel;
  explicit_consent_granted: boolean;
  sandbox_backend: string | null;
  sandbox_available: boolean;
  sandbox_isolated_verified: boolean;
  cpu_single_thread_ops_per_sec: number | null;
  cpu_multi_thread_ops_per_sec: number | null;
  memory_bandwidth_mb_s: number | null;
  ram_available_mb: number | null;
  max_cpu_percent_used: number;
  max_ram_percent_used: number;
  duration_ms: number;
  recorded_at: string;
}
