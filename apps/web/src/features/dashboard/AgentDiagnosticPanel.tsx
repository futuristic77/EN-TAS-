'use client';

import React, { useState } from 'react';
import { Monitor, Terminal, Upload, X } from 'lucide-react';
import type { LocalDiagnosticReport } from '../../types';

interface AgentDiagnosticPanelProps {
  onReportImported: (report: LocalDiagnosticReport) => void;
  onClose: () => void;
}

function isValidDiagnosticReport(candidate: unknown): candidate is LocalDiagnosticReport {
  if (!candidate || typeof candidate !== 'object') return false;
  const obj = candidate as Record<string, unknown>;
  return (
    obj.mode === 'local_diagnostic' &&
    typeof obj.agentFingerprint === 'string' &&
    typeof obj.hostname === 'string' &&
    typeof obj.cpuModel === 'string' &&
    typeof obj.cpuThreadsLogical === 'number' &&
    typeof obj.ramTotalMb === 'number' &&
    Array.isArray(obj.gpus) &&
    typeof obj.limits === 'object' &&
    obj.limits !== null
  );
}

export function AgentDiagnosticPanel({ onReportImported, onClose }: AgentDiagnosticPanelProps) {
  const [rawJson, setRawJson] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);

  const handleParseText = (text: string) => {
    setParseError(null);
    try {
      const parsed: unknown = JSON.parse(text);
      if (!isValidDiagnosticReport(parsed)) {
        setParseError(
          'JSON invalide : utilisez la sortie exacte de "python3 agents/desktop/src/main.py --diagnostic --json".'
        );
        return;
      }
      onReportImported(parsed);
    } catch {
      setParseError('Format JSON invalide. Collez la sortie brute complète de l’agent.');
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setRawJson(text);
    handleParseText(text);
  };

  return (
    <section
      aria-label="Diagnostic matériel de votre machine contributrice"
      className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
    >
      <div className="flex items-start justify-between gap-4 border-b border-slate-100 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-teal-800">
            <Monitor className="w-4 h-4" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-900">
              Diagnostic matériel côté contributeur (agent desktop)
            </h2>
          </div>
          <p className="text-xs text-slate-600">
            Pour éviter toute confusion avec le serveur web, l’inspection matérielle s’exécute{' '}
            <strong>uniquement sur votre propre ordinateur</strong> (hors ligne par défaut). Aucune
            donnée n’est envoyée sans consentement explicite.
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1.5 text-slate-500 hover:text-slate-900 rounded-md"
          aria-label="Fermer l’assistant diagnostic"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
            <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>1. Diagnostic hors ligne (Linux / Windows)</span>
          </div>
          <pre className="text-xs font-mono text-slate-800 bg-white border border-slate-200 rounded p-2.5 overflow-x-auto">
{`# Linux / macOS
python3 agents/desktop/src/main.py --diagnostic --json

# Windows (PowerShell)
python agents\\desktop\\src\\main.py --diagnostic --json`}
          </pre>
        </div>

        <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
            <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>2. Connexion réseau avec consentement explicite</span>
          </div>
          <pre className="text-xs font-mono text-slate-800 bg-white border border-slate-200 rounded p-2.5 overflow-x-auto">
{`python3 agents/desktop/src/main.py --grant-consent --connect-once --api-url https://votre-api/api/v1`}
          </pre>
          <p className="text-xs text-slate-500">
            Arrêt d’urgence immédiat : <code className="font-mono">--emergency-stop</code>
          </p>
        </div>
      </div>

      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <label htmlFor="agent-json-input" className="text-xs font-medium text-slate-700">
            3. Inspecter localement le JSON produit par votre agent (traité dans votre navigateur)
          </label>
          <label className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer w-fit">
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Importer un fichier .json</span>
            <input type="file" accept="application/json,.json" onChange={handleFileChange} className="sr-only" />
          </label>
        </div>

        <textarea
          id="agent-json-input"
          rows={5}
          value={rawJson}
          onChange={(e) => setRawJson(e.target.value)}
          placeholder='Collez ici la sortie JSON de "--diagnostic --json"...'
          className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
        />

        {parseError ? (
          <p role="alert" className="text-xs text-red-700">
            {parseError}
          </p>
        ) : null}

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => handleParseText(rawJson)}
            disabled={!rawJson.trim()}
            className="px-4 py-2 text-xs font-medium text-white bg-teal-700 hover:bg-teal-800 disabled:opacity-50 rounded-md"
          >
            Valider et afficher le rapport client
          </button>
        </div>
      </div>
    </section>
  );
}
