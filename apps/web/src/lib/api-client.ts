import type {
  DashboardSnapshot,
  LocalDiagnosticReport,
  NetworkSettings,
} from '../types';

const API_BASE =
  (typeof process !== 'undefined' && process.env?.NEXT_PUBLIC_API_URL) || '/api/v1';

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    let detail = `Erreur HTTP ${response.status}`;
    try {
      const payload = (await response.json()) as { detail?: string };
      if (payload.detail) {
        detail = payload.detail;
      }
    } catch {
      // Ignore parse error on non-JSON responses
    }
    throw new Error(detail);
  }

  return (await response.json()) as T;
}

export const entasApi = {
  getDashboard(): Promise<DashboardSnapshot> {
    return requestJson<DashboardSnapshot>('/dashboard');
  },
  runLocalDiagnostic(): Promise<LocalDiagnosticReport> {
    return requestJson<LocalDiagnosticReport>('/local-diagnostic', { method: 'POST' });
  },
  registerLocalMachine(): Promise<{ snapshot: DashboardSnapshot }> {
    return requestJson<{ snapshot: DashboardSnapshot }>('/devices/register-local', {
      method: 'POST',
    });
  },
  revokeDevice(deviceId: string): Promise<{ snapshot: DashboardSnapshot }> {
    return requestJson<{ snapshot: DashboardSnapshot }>(`/devices/${encodeURIComponent(deviceId)}/revoke`, {
      method: 'POST',
    });
  },
  toggleDevicePause(deviceId: string): Promise<{ snapshot: DashboardSnapshot }> {
    return requestJson<{ snapshot: DashboardSnapshot }>(`/devices/${encodeURIComponent(deviceId)}/toggle-pause`, {
      method: 'POST',
    });
  },
  clearDemoData(): Promise<DashboardSnapshot> {
    return requestJson<DashboardSnapshot>('/demo/clear', { method: 'POST' });
  },
  restoreDemoData(): Promise<DashboardSnapshot> {
    return requestJson<DashboardSnapshot>('/demo/restore', { method: 'POST' });
  },
  updateSettings(settings: Partial<NetworkSettings>): Promise<DashboardSnapshot> {
    return requestJson<DashboardSnapshot>('/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    });
  },
};
