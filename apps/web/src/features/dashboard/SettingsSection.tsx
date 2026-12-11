'use client';

import React, { useEffect, useState } from 'react';
import type { AgentSessionRecord, NetworkSettings } from '../../types';

interface SettingsSectionProps {
  settings: NetworkSettings;
  sessions: AgentSessionRecord[];
  canManageSettings: boolean;
  onSaveSettings: (updated: Partial<NetworkSettings>) => void;
  onRevokeDevice: (deviceId: string) => void;
  isBusy: boolean;
}

export function SettingsSection({
  settings,
  sessions,
  canManageSettings,
  onSaveSettings,
  onRevokeDevice,
  isBusy,
}: SettingsSectionProps) {
  const [heartbeatInterval, setHeartbeatInterval] = useState(settings.heartbeatIntervalSeconds);
  const [staleTimeout, setStaleTimeout] = useState(settings.staleDeviceTimeoutSeconds);
  const [maxCpu, setMaxCpu] = useState(settings.defaultMaxCpuPercent);
  const [maxRam, setMaxRam] = useState(settings.defaultMaxRamPercent);
  const [maxGpu, setMaxGpu] = useState(settings.defaultMaxGpuPercent);
  const [requireConsent, setRequireConsent] = useState(settings.requireExplicitConsent);

  useEffect(() => {
    setHeartbeatInterval(settings.heartbeatIntervalSeconds);
    setStaleTimeout(settings.staleDeviceTimeoutSeconds);
    setMaxCpu(settings.defaultMaxCpuPercent);
    setMaxRam(settings.defaultMaxRamPercent);
    setMaxGpu(settings.defaultMaxGpuPercent);
    setRequireConsent(settings.requireExplicitConsent);
  }, [settings]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSaveSettings({
      heartbeatIntervalSeconds: heartbeatInterval,
      staleDeviceTimeoutSeconds: staleTimeout,
      defaultMaxCpuPercent: maxCpu,
      defaultMaxRamPercent: maxRam,
      defaultMaxGpuPercent: maxGpu,
      requireExplicitConsent: requireConsent,
    });
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <form
          onSubmit={handleSubmit}
          className="lg:col-span-2 bg-white border border-slate-200 rounded-lg p-6 space-y-5"
        >
          <div className="border-b border-slate-100 pb-3">
            <h2 className="text-base font-semibold text-slate-900">Paramètres réseau et plafonds par défaut</h2>
            <p className="text-xs text-slate-500">
              Ces limites s’appliquent aux nouveaux enregistrements d’agents locaux.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Intervalle de heartbeat (secondes)</span>
              <input
                type="number"
                min={15}
                max={300}
                value={heartbeatInterval}
                onChange={(e) => setHeartbeatInterval(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Délai d’inactivité hors ligne (secondes)</span>
              <input
                type="number"
                min={30}
                max={600}
                value={staleTimeout}
                onChange={(e) => setStaleTimeout(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Plafond CPU par défaut (%)</span>
              <input
                type="number"
                min={10}
                max={90}
                value={maxCpu}
                onChange={(e) => setMaxCpu(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Plafond RAM par défaut (%)</span>
              <input
                type="number"
                min={10}
                max={90}
                value={maxRam}
                onChange={(e) => setMaxRam(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Plafond GPU par défaut (%)</span>
              <input
                type="number"
                min={0}
                max={90}
                value={maxGpu}
                onChange={(e) => setMaxGpu(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
              />
            </label>
          </div>

          <label className="flex items-center gap-2.5 pt-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={requireConsent}
              onChange={(e) => setRequireConsent(e.target.checked)}
              className="rounded border-slate-300 text-teal-700 focus:ring-teal-700"
            />
            <span>Exiger un consentement local explicite avant tout enregistrement d’agent</span>
          </label>

          <div className="pt-2 flex items-center justify-between gap-4">
            {!canManageSettings ? (
              <span className="text-xs text-amber-800">
                Modification réservée aux rôles administrateur ou opérateur.
              </span>
            ) : (
              <span />
            )}
            <button
              type="submit"
              disabled={isBusy || !canManageSettings}
              className="px-4 py-2 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 rounded-md disabled:opacity-60"
            >
              Enregistrer les paramètres
            </button>
          </div>
        </form>

        <aside className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="text-base font-semibold text-slate-900">Informations du projet</h2>
          </div>

          <dl className="space-y-3 text-sm">
            <div>
              <dt className="text-xs text-slate-500">Nom de l’infrastructure</dt>
              <dd className="font-medium text-slate-900">{settings.networkName}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500">Slogan</dt>
              <dd className="text-slate-800">{settings.slogan}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500">Exécution distante de tâches</dt>
              <dd className="text-slate-700 font-mono text-xs">Désactivée (Foundation 01)</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500">Paiements & Portefeuille</dt>
              <dd className="text-slate-700 font-mono text-xs">Désactivés (Foundation 01)</dd>
            </div>
          </dl>

          <div className="pt-3 border-t border-slate-100 space-y-2">
            <p className="text-xs font-medium text-slate-700">
              Sessions actives ({sessions.filter((s) => s.isActive).length})
            </p>
            {sessions.filter((s) => s.isActive).length === 0 ? (
              <p className="text-xs text-slate-500">
                {canManageSettings
                  ? 'Aucune session active.'
                  : 'Détails des sessions masqués pour ce rôle.'}
              </p>
            ) : (
              <ul className="space-y-2">
                {sessions
                  .filter((s) => s.isActive)
                  .map((s) => (
                    <li key={s.id} className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-slate-700 truncate">{s.tokenPrefix}…</span>
                      {canManageSettings ? (
                        <button
                          type="button"
                          onClick={() => onRevokeDevice(s.deviceId)}
                          disabled={isBusy}
                          className="text-red-700 hover:underline shrink-0"
                        >
                          Révoquer
                        </button>
                      ) : null}
                    </li>
                  ))}
              </ul>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
