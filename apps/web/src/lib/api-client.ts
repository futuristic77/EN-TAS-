import type {
  AuthTokenResponse,
  AuthUserProfile,
  BootstrapStatusResponse,
  DashboardSnapshot,
  NetworkSettings,
} from '../types';

const API_BASE =
  (typeof process !== 'undefined' && process.env?.NEXT_PUBLIC_API_URL) || '/api/v1';

let inMemoryAccessToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setApiAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getApiAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
  options?: { skipAuth?: boolean }
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };

  if (!options?.skipAuth && inMemoryAccessToken && !headers.Authorization) {
    headers.Authorization = `Bearer ${inMemoryAccessToken}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });

  if (response.status === 401 && !options?.skipAuth) {
    inMemoryAccessToken = null;
    unauthorizedHandler?.();
  }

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
  getHealth(): Promise<{ status: string; service: string; version: string }> {
    return requestJson('/health', undefined, { skipAuth: true });
  },
  getBootstrapStatus(): Promise<BootstrapStatusResponse> {
    return requestJson<BootstrapStatusResponse>('/auth/bootstrap-status', undefined, {
      skipAuth: true,
    });
  },
  bootstrapAdmin(input: {
    email: string;
    displayName: string;
    password: string;
    bootstrapToken: string;
  }): Promise<AuthTokenResponse> {
    return requestJson<AuthTokenResponse>(
      '/auth/bootstrap-admin',
      {
        method: 'POST',
        headers: {
          'X-Bootstrap-Token': input.bootstrapToken,
        },
        body: JSON.stringify({
          email: input.email,
          display_name: input.displayName,
          password: input.password,
        }),
      },
      { skipAuth: true }
    );
  },
  register(input: {
    email: string;
    displayName: string;
    password: string;
    role: 'contributor' | 'viewer';
  }): Promise<AuthTokenResponse> {
    return requestJson<AuthTokenResponse>(
      '/auth/register',
      {
        method: 'POST',
        body: JSON.stringify({
          email: input.email,
          display_name: input.displayName,
          password: input.password,
          role: input.role,
        }),
      },
      { skipAuth: true }
    );
  },
  login(input: { email: string; password: string }): Promise<AuthTokenResponse> {
    return requestJson<AuthTokenResponse>(
      '/auth/login',
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      { skipAuth: true }
    );
  },
  getMe(): Promise<AuthUserProfile> {
    return requestJson<AuthUserProfile>('/auth/me');
  },
  getDashboard(): Promise<DashboardSnapshot> {
    return requestJson<DashboardSnapshot>('/dashboard');
  },
  revokeDevice(deviceId: string): Promise<{ snapshot: DashboardSnapshot }> {
    return requestJson<{ snapshot: DashboardSnapshot }>(
      `/devices/${encodeURIComponent(deviceId)}/revoke`,
      { method: 'POST' }
    );
  },
  toggleDevicePause(deviceId: string): Promise<{ snapshot: DashboardSnapshot }> {
    return requestJson<{ snapshot: DashboardSnapshot }>(
      `/devices/${encodeURIComponent(deviceId)}/toggle-pause`,
      { method: 'POST' }
    );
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
