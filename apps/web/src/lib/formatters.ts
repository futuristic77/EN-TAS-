export function formatDateTime(iso: string | null): string {
  if (!iso) {
    return 'Jamais';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return new Intl.DateTimeFormat('fr-FR', {
    dateStyle: 'short',
    timeStyle: 'short',
  }).format(date);
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null || seconds < 0) {
    return '—';
  }
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (hrs > 0) {
    return `${hrs}h ${String(mins).padStart(2, '0')}m`;
  }
  if (mins > 0) {
    return `${mins}m ${String(secs).padStart(2, '0')}s`;
  }
  return `${secs}s`;
}

export function formatRamGb(mb: number | null): string {
  if (mb === null || mb <= 0) {
    return 'Non vérifié';
  }
  return `${(mb / 1024).toFixed(1)} Go`;
}

export function formatOriginLabel(origin: 'demo' | 'live_agent' | 'local_diagnostic'): string {
  switch (origin) {
    case 'demo':
      return 'Données de démonstration';
    case 'local_diagnostic':
      return 'Diagnostic local vérifié';
    case 'live_agent':
      return 'Agent connecté';
  }
}

export function formatDeviceStatusLabel(status: string): { label: string; colorClass: string } {
  switch (status) {
    case 'online':
      return { label: 'Connectée', colorClass: 'text-emerald-700' };
    case 'paused':
      return { label: 'En pause', colorClass: 'text-amber-700' };
    case 'revoked':
      return { label: 'Révoquée', colorClass: 'text-red-700' };
    default:
      return { label: 'Hors ligne', colorClass: 'text-slate-600' };
  }
}
