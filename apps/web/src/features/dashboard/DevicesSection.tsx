'use client';

import React, { useMemo, useState } from 'react';
import type { DeviceRecord } from '../../types';
import {
  formatDateTime,
  formatDeviceStatusLabel,
  formatOriginLabel,
} from '../../lib/formatters';

interface DevicesSectionProps {
  devices: DeviceRecord[];
  canManageDevices: boolean;
  onTogglePause: (deviceId: string) => void;
  onRevoke: (deviceId: string) => void;
  isBusy: boolean;
}

export function DevicesSection({
  devices,
  canManageDevices,
  onTogglePause,
  onRevoke,
  isBusy,
}: DevicesSectionProps) {
  const [statusFilter, setStatusFilter] = useState<'all' | 'online' | 'offline' | 'revoked'>('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return devices.filter((device) => {
      const matchesStatus =
        statusFilter === 'all'
          ? true
          : statusFilter === 'offline'
            ? device.status === 'offline' || device.status === 'paused'
            : device.status === statusFilter;
      const matchesQuery =
        !q ||
        device.displayName.toLowerCase().includes(q) ||
        device.hostname.toLowerCase().includes(q) ||
        device.id.toLowerCase().includes(q);
      return matchesStatus && matchesQuery;
    });
  }, [devices, statusFilter, query]);

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
          {(
            [
              { id: 'all', label: 'Toutes' },
              { id: 'online', label: 'Connectées' },
              { id: 'offline', label: 'Hors ligne / Pause' },
              { id: 'revoked', label: 'Révoquées' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setStatusFilter(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                statusFilter === tab.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Rechercher par nom ou identifiant…"
          aria-label="Rechercher une machine"
          className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-md w-full sm:w-72 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
        />
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            Aucune machine ne correspond à ce filtre.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/60 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">Machine & Identifiant</th>
                  <th className="py-3 px-4">Système</th>
                  <th className="py-3 px-4">Connexion</th>
                  <th className="py-3 px-4">Dernière communication</th>
                  <th className="py-3 px-4">Statut agent</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {filtered.map((device) => {
                  const statusMeta = formatDeviceStatusLabel(device.status);
                  return (
                    <tr key={device.id} className="hover:bg-slate-50/70">
                      <td className="py-3.5 px-4">
                        <p className="font-medium text-slate-900">{device.displayName}</p>
                        <p className="text-xs text-slate-500 font-mono tabular-nums">
                          {device.id} · {formatOriginLabel(device.origin)}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 text-slate-700">
                        <p className="capitalize">{device.osFamily}</p>
                        <p className="text-xs text-slate-500">{device.osVersion}</p>
                      </td>
                      <td className="py-3.5 px-4">
                        <span className={`text-xs font-semibold ${statusMeta.colorClass}`}>
                          {statusMeta.label}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 font-mono tabular-nums">
                        {formatDateTime(device.lastHeartbeatAt)}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-700 font-mono">
                        v{device.agentVersion} · {device.permissionMode}
                      </td>
                      <td className="py-3.5 px-4 text-right whitespace-nowrap space-x-2">
                        {device.status === 'revoked' ? (
                          <span className="text-xs text-slate-400">Session révoquée</span>
                        ) : canManageDevices ? (
                          <>
                            <button
                              type="button"
                              onClick={() => onTogglePause(device.id)}
                              disabled={isBusy}
                              className="px-2.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 hover:bg-slate-50 rounded"
                            >
                              {device.status === 'online' ? 'Suspendre' : 'Activer'}
                            </button>
                            <button
                              type="button"
                              onClick={() => onRevoke(device.id)}
                              disabled={isBusy}
                              className="px-2.5 py-1.5 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded"
                            >
                              Révoquer
                            </button>
                          </>
                        ) : (
                          <span className="text-xs text-slate-400">Lecture seule</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
