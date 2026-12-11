'use client';

import { useCallback, useEffect, useState } from 'react';
import { entasApi } from '../lib/api-client';
import type { DashboardSnapshot } from '../types';

export function useDashboardSnapshot(isAuthenticated: boolean) {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!isAuthenticated) {
      setSnapshot(null);
      setLoading(false);
      setError(null);
      return;
    }
    setLoading(true);
    try {
      setError(null);
      const data = await entasApi.getDashboard();
      setSnapshot(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur de chargement.');
    } finally {
      setLoading(false);
    }
  }, [isAuthenticated]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { snapshot, setSnapshot, loading, error, refresh };
}
