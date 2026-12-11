import React from 'react';
import type { ContributionRecord } from '../../types';
import { formatDateTime, formatOriginLabel } from '../../lib/formatters';
import { DataNoticeBanner } from '../../components/DataNoticeBanner';

interface ContributionsSectionProps {
  contributions: ContributionRecord[];
}

export function ContributionsSection({ contributions }: ContributionsSectionProps) {
  const totalMinutes = contributions.reduce((acc, row) => acc + row.uptimeMinutes, 0);

  return (
    <div className="space-y-5">
      <DataNoticeBanner
        title="Suivi préparatoire des contributions"
        message="Les entrées ci-dessous préparent la comptabilisation des fenêtres de disponibilité et des plafonds autorisés. Aucune contribution productive réelle n’est facturée ou récompensée en Foundation 01."
      />

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Enregistrements de disponibilité</p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {contributions.length}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Durée cumulée observée</p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {totalMinutes} min
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Mode d’évaluation</p>
          <p className="mt-2 text-base font-semibold text-slate-900">Phase 02 en attente</p>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {contributions.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            Aucun historique de contribution enregistré.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/60 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">Machine contributrice</th>
                  <th className="py-3 px-4">Fenêtre</th>
                  <th className="py-3 px-4">Disponibilité</th>
                  <th className="py-3 px-4">Ressources autorisées</th>
                  <th className="py-3 px-4">Statut</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {contributions.map((row) => (
                  <tr key={row.id}>
                    <td className="py-3.5 px-4">
                      <p className="font-medium text-slate-900">{row.deviceName}</p>
                      <p className="text-xs text-slate-500">{formatOriginLabel(row.origin)}</p>
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-600">
                      {formatDateTime(row.periodStart)} → {formatDateTime(row.periodEnd)}
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-900">
                      {row.uptimeMinutes} min
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-700">
                      CPU {row.authorizedCpuPercent}% · RAM {row.authorizedRamPercent}% · GPU {row.authorizedGpuPercent}%
                    </td>
                    <td className="py-3.5 px-4 text-xs font-medium text-slate-600">
                      {row.status === 'recorded_demo' ? 'Exemple démo' : 'En attente Phase 02'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
