'use client';

import { useCallback, useEffect, useState } from 'react';
import { entasApi } from '../lib/api-client';
import type { DashboardSnapshot } from '../types';

export function useDashboardSnapshot() {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setError(null);
      const data = await entasApi.getDashboard();
      setSnapshot(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur de chargement.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { snapshot, setSnapshot, loading, error, refresh };
}
