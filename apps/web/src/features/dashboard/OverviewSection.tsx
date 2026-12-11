import React from 'react';
import type { LocalDiagnosticReport, NetworkOverview } from '../../types';
import { formatDateTime, formatRamGb } from '../../lib/formatters';
import { DataNoticeBanner } from '../../components/DataNoticeBanner';

interface OverviewSectionProps {
  overview: NetworkOverview;
  demoDisclaimer: string;
  localReport: LocalDiagnosticReport | null;
  onRegisterLocalMachine: () => void;
  onClearDemo: () => void;
  onRestoreDemo: () => void;
  isBusy: boolean;
}

export function OverviewSection({
  overview,
  demoDisclaimer,
  localReport,
  onRegisterLocalMachine,
  onClearDemo,
  onRestoreDemo,
  isBusy,
}: OverviewSectionProps) {
  const networkStateLabel =
    overview.networkState === 'foundation_standby'
      ? 'Veille Foundation 01'
      : overview.networkState === 'degraded'
        ? 'Dégradé'
        : 'Local uniquement';

  return (
    <div className="space-y-6">
      <DataNoticeBanner
        title={overview.demoModeActive ? 'Données de démonstration actives' : 'Données locales uniquement'}
        message={
          overview.demoModeActive
            ? demoDisclaimer
            : 'Les données de démonstration ont été retirées. Seules les machines enregistrées localement apparaissent.'
        }
        tone={overview.demoModeActive ? 'caution' : 'neutral'}
        action={
          overview.demoModeActive ? (
            <button
              type="button"
              onClick={onClearDemo}
              disabled={isBusy}
              className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              Masquer les données démo
            </button>
          ) : (
            <button
              type="button"
              onClick={onRestoreDemo}
              disabled={isBusy}
              className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              Restaurer l’exemple démo
            </button>
          )
        }
      />

      {/* Primary KPI Grid */}
      <section aria-label="Indicateurs du réseau">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <p className="text-xs font-medium text-slate-500">Machines enregistrées</p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {overview.registeredDevices}
            </p>
            <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              {overview.connectedDevices} connectées · {overview.offlineDevices} hors ligne
            </p>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <p className="text-xs font-medium text-slate-500">Threads CPU détectés</p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {overview.totalCpuThreads}
            </p>
            <p className="mt-1 text-xs text-slate-500">Agrégat des nœuds inventoriés</p>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <p className="text-xs font-medium text-slate-500">Mémoire RAM détectée</p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {overview.totalRamGb} Go
            </p>
            <p className="mt-1 text-xs text-slate-500">Capacité physique déclarée</p>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <p className="text-xs font-medium text-slate-500">GPU détectés</p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {overview.detectedGpus}
            </p>
            <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              {overview.totalVramGb > 0 ? `${overview.totalVramGb} Go VRAM cumulés` : `État : ${networkStateLabel}`}
            </p>
          </div>
        </div>
      </section>

      {/* Local Python Agent Diagnostic Output (if run) */}
      {localReport ? (
        <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Résultat du diagnostic local vérifié
              </h2>
              <p className="text-xs text-slate-500 font-mono tabular-nums">
                {localReport.hostname} · {localReport.agentFingerprint} · {formatDateTime(localReport.collectedAt)}
              </p>
            </div>
            <button
              type="button"
              onClick={onRegisterLocalMachine}
              disabled={isBusy}
              className="px-4 py-2 text-xs font-medium text-white bg-teal-700 hover:bg-teal-800 rounded-md whitespace-nowrap"
            >
              Enregistrer cette machine
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2 border-t border-slate-100 text-sm">
            <div>
              <p className="text-xs text-slate-500">Processeur</p>
              <p className="font-medium text-slate-900 mt-0.5">{localReport.cpuModel}</p>
              <p className="text-xs text-slate-500 font-mono tabular-nums">
                {localReport.cpuThreadsLogical} threads · {localReport.cpuArchitecture}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Système & Mémoire</p>
              <p className="font-medium text-slate-900 mt-0.5">
                {localReport.osName} {localReport.osRelease}
              </p>
              <p className="text-xs text-slate-500 font-mono tabular-nums">
                {formatRamGb(localReport.ramTotalMb)} RAM totale
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500">GPU & Limites</p>
              <p className="font-medium text-slate-900 mt-0.5 font-mono tabular-nums">
                {localReport.gpus.length} GPU détecté(s)
              </p>
              <p className="text-xs text-slate-500 font-mono tabular-nums">
                Plafonds : {localReport.limits.maxCpuPercent}% CPU · {localReport.limits.maxRamPercent}% RAM
              </p>
            </div>
          </div>
        </section>
      ) : null}

      {/* Recent Network Activity */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Activité récente</h2>
            <p className="text-xs text-slate-500">
              Journal d’audit réseau · État général : {networkStateLabel}
            </p>
          </div>
        </div>

        {overview.recentAuditLogs.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            Aucun événement enregistré pour le moment. Lancez un diagnostic local pour inspecter cet hôte.
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {overview.recentAuditLogs.map((log) => (
              <div key={log.id} className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="space-y-0.5 min-w-0">
                  <div className="flex items-center gap-2 text-xs text-slate-500">
                    <span className="font-mono font-medium text-slate-800">{log.action}</span>
                    <span aria-hidden="true">·</span>
                    <span>{log.actorLabel}</span>
                    {log.origin === 'demo' ? (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-amber-700">Démo</span>
                      </>
                    ) : null}
                  </div>
                  <p className="text-sm text-slate-700 truncate">{log.detail}</p>
                </div>
                <span className="text-xs text-slate-500 font-mono tabular-nums shrink-0">
                  {formatDateTime(log.createdAt)}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
