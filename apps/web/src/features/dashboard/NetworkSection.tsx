import React from 'react';
import type { AgentSessionRecord, DeviceRecord, NetworkOverview } from '../../types';
import { formatDateTime, formatDeviceStatusLabel, formatDuration } from '../../lib/formatters';

interface NetworkSectionProps {
  overview: NetworkOverview;
  devices: DeviceRecord[];
  sessions: AgentSessionRecord[];
}

export function NetworkSection({ overview, devices, sessions }: NetworkSectionProps) {
  const availabilityRate =
    overview.registeredDevices > 0
      ? Math.round((overview.connectedDevices / overview.registeredDevices) * 100)
      : 0;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Taux de présence instantané</p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {availabilityRate}%
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {overview.connectedDevices} / {overview.registeredDevices} machines actives
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Sessions d’agents actives</p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {sessions.filter((s) => s.isActive).length}
          </p>
          <p className="mt-1 text-xs text-slate-500">Jetons Bearer révocables enregistrés</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Communication client / ordonnanceur</p>
          <p className="mt-2 text-base font-semibold text-slate-900">Veille télémétrique uniquement</p>
          <p className="mt-1 text-xs text-slate-500">Aucun flux de calcul distant ouvert</p>
        </div>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">État des connexions et disponibilité</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/60 text-xs font-medium text-slate-500">
                <th className="py-3 px-4">Nœud</th>
                <th className="py-3 px-4">État</th>
                <th className="py-3 px-4">Mode permission</th>
                <th className="py-3 px-4">Temps de session</th>
                <th className="py-3 px-4">Dernier battement</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {devices.map((device) => {
                const st = formatDeviceStatusLabel(device.status);
                return (
                  <tr key={device.id}>
                    <td className="py-3 px-4 font-medium text-slate-900">{device.displayName}</td>
                    <td className="py-3 px-4">
                      <span className={`text-xs font-semibold ${st.colorClass}`}>{st.label}</span>
                    </td>
                    <td className="py-3 px-4 text-xs font-mono text-slate-700">{device.permissionMode}</td>
                    <td className="py-3 px-4 text-xs font-mono tabular-nums text-slate-700">
                      {formatDuration(device.uptimeSeconds)}
                    </td>
                    <td className="py-3 px-4 text-xs font-mono tabular-nums text-slate-500">
                      {formatDateTime(device.lastHeartbeatAt)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">Sessions d’authentification des agents</h2>
        </div>
        <div className="overflow-x-auto">
          {sessions.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              Aucune session visible (aucune session active ou accès réservé aux rôles administrateur / opérateur).
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/60 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">Session</th>
                  <th className="py-3 px-4">Préfixe du jeton</th>
                  <th className="py-3 px-4">Empreinte IP (SHA-256)</th>
                  <th className="py-3 px-4">Émission</th>
                  <th className="py-3 px-4">Statut</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {sessions.map((session) => (
                  <tr key={session.id}>
                    <td className="py-3 px-4 text-xs font-mono text-slate-800">{session.id}</td>
                    <td className="py-3 px-4 text-xs font-mono text-slate-700">{session.tokenPrefix}…</td>
                    <td className="py-3 px-4 text-xs font-mono text-slate-500">{session.lastIpHash ?? '—'}</td>
                    <td className="py-3 px-4 text-xs font-mono tabular-nums text-slate-500">
                      {formatDateTime(session.issuedAt)}
                    </td>
                    <td className="py-3 px-4 text-xs font-semibold">
                      {session.isActive ? (
                        <span className="text-emerald-700">Active</span>
                      ) : (
                        <span className="text-red-700">Révoquée</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
