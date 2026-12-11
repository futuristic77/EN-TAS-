import React from 'react';
import type { WalletLedgerEntry } from '../../types';
import { formatDateTime } from '../../lib/formatters';
import { DataNoticeBanner } from '../../components/DataNoticeBanner';

interface EarningsSectionProps {
  ledgerEntries: WalletLedgerEntry[];
  earningsDisclaimer: string;
}

export function EarningsSection({ ledgerEntries, earningsDisclaimer }: EarningsSectionProps) {
  return (
    <div className="space-y-5">
      <DataNoticeBanner
        title="Paiements et revenus non disponibles en Foundation 01"
        message={earningsDisclaimer}
        tone="caution"
      />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Solde réel disponible</p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            Non activé
          </p>
          <p className="mt-1 text-xs text-slate-500">Aucun portefeuille opérationnel</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Modèle de commission</p>
          <p className="mt-2 text-base font-semibold text-slate-900">À définir en Phase économique</p>
          <p className="mt-1 text-xs text-slate-500">Rétribution transparente après validation technique</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Retraits & Paiements futurs</p>
          <p className="mt-2 text-base font-semibold text-slate-900">Désactivés</p>
          <p className="mt-1 text-xs text-slate-500">Contrainte base de données : valeur réelle = FALSE</p>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">Journal comptable préparatoire</h2>
        </div>

        {ledgerEntries.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            Aucune écriture comptable. Les paiements ne sont pas activés dans cette fondation.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/60 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">Type d’entrée</th>
                  <th className="py-3 px-4">Description</th>
                  <th className="py-3 px-4">Montant indicatif</th>
                  <th className="py-3 px-4">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {ledgerEntries.map((entry) => (
                  <tr key={entry.id}>
                    <td className="py-3.5 px-4 text-xs font-mono text-slate-700">{entry.entryType}</td>
                    <td className="py-3.5 px-4 text-xs text-slate-700">{entry.description}</td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-600">
                      {entry.amountDisplay} ({entry.currencyCode})
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-500">
                      {formatDateTime(entry.createdAt)}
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
