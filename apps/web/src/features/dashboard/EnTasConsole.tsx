'use client';

import React, { useState } from 'react';
import { ShellLayout } from '../../components/ShellLayout';
import { useDashboardSnapshot } from '../../hooks/useDashboard';
import { entasApi } from '../../lib/api-client';
import type {
  DashboardSectionId,
  LocalDiagnosticReport,
  NetworkSettings,
} from '../../types';
import { ContributionsSection } from './ContributionsSection';
import { DevicesSection } from './DevicesSection';
import { EarningsSection } from './EarningsSection';
import { HardwareSection } from './HardwareSection';
import { NetworkSection } from './NetworkSection';
import { OverviewSection } from './OverviewSection';
import { SettingsSection } from './SettingsSection';
import { TasksSection } from './TasksSection';

interface EnTasConsoleProps {
  initialSection?: DashboardSectionId;
}

export function EnTasConsole({ initialSection = 'overview' }: EnTasConsoleProps) {
  const [activeSection, setActiveSection] = useState<DashboardSectionId>(initialSection);
  const {
    snapshot,
    setSnapshot,
    loading,
    error: loadError,
    refresh: loadSnapshot,
  } = useDashboardSnapshot();
  const [localReport, setLocalReport] = useState<LocalDiagnosticReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [diagnosticRunning, setDiagnosticRunning] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const errorMessage = actionError ?? loadError;
  const setErrorMessage = setActionError;

  const handleRunDiagnostic = async () => {
    setDiagnosticRunning(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const report = await entasApi.runLocalDiagnostic();
      setLocalReport(report);
      setActiveSection('overview');
      setStatusMessage('Diagnostic matériel local exécuté via l’agent Python.');
      await loadSnapshot();
    } catch (error) {
      setErrorMessage(
        error instanceof Error ? error.message : 'Échec du diagnostic local Python.'
      );
    } finally {
      setDiagnosticRunning(false);
    }
  };

  const handleRegisterLocalMachine = async () => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await entasApi.registerLocalMachine();
      setSnapshot(res.snapshot);
      setStatusMessage('Machine locale enregistrée avec consentement explicite.');
    } catch (error) {
      setErrorMessage(
        error instanceof Error ? error.message : 'Impossible d’enregistrer la machine locale.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleTogglePause = async (deviceId: string) => {
    setBusy(true);
    setErrorMessage(null);
    try {
      const res = await entasApi.toggleDevicePause(deviceId);
      setSnapshot(res.snapshot);
    } catch (error) {
      setErrorMessage(
        error instanceof Error ? error.message : 'Impossible de modifier l’état de la machine.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setBusy(true);
    setErrorMessage(null);
    try {
      const res = await entasApi.revokeDevice(deviceId);
      setSnapshot(res.snapshot);
      setStatusMessage('Session de l’agent révoquée.');
    } catch (error) {
      setErrorMessage(
        error instanceof Error ? error.message : 'Impossible de révoquer la session.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleClearDemo = async () => {
    setBusy(true);
    setErrorMessage(null);
    try {
      const next = await entasApi.clearDemoData();
      setSnapshot(next);
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Échec du masquage des données démo.');
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreDemo = async () => {
    setBusy(true);
    setErrorMessage(null);
    try {
      const next = await entasApi.restoreDemoData();
      setSnapshot(next);
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Échec de la restauration démo.');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSettings = async (updated: Partial<NetworkSettings>) => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const next = await entasApi.updateSettings(updated);
      setSnapshot(next);
      setStatusMessage('Paramètres réseau mis à jour.');
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Échec de l’enregistrement.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <ShellLayout
      activeSection={activeSection}
      onSelectSection={setActiveSection}
      onRunDiagnostic={handleRunDiagnostic}
      isDiagnosticRunning={diagnosticRunning}
      demoModeActive={snapshot?.overview.demoModeActive ?? false}
    >
      {errorMessage ? (
        <div
          role="alert"
          className="px-4 py-3 text-sm text-red-900 bg-red-50 border border-red-200 rounded-lg flex items-center justify-between gap-4"
        >
          <span>{errorMessage}</span>
          <button
            type="button"
            onClick={() => void loadSnapshot()}
            className="text-xs font-semibold underline shrink-0"
          >
            Réessayer
          </button>
        </div>
      ) : null}

      {statusMessage ? (
        <div
          role="status"
          className="px-4 py-3 text-sm text-teal-900 bg-teal-50 border border-teal-200 rounded-lg"
        >
          {statusMessage}
        </div>
      ) : null}

      {loading || !snapshot ? (
        <div className="space-y-4" aria-busy="true">
          <div className="h-20 bg-white border border-slate-200 rounded-lg animate-pulse" />
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="h-28 bg-white border border-slate-200 rounded-lg animate-pulse" />
            <div className="h-28 bg-white border border-slate-200 rounded-lg animate-pulse" />
            <div className="h-28 bg-white border border-slate-200 rounded-lg animate-pulse" />
            <div className="h-28 bg-white border border-slate-200 rounded-lg animate-pulse" />
          </div>
        </div>
      ) : (
        <>
          {activeSection === 'overview' && (
            <OverviewSection
              overview={snapshot.overview}
              demoDisclaimer={snapshot.foundationNotices.demoDisclaimer}
              localReport={localReport}
              onRegisterLocalMachine={handleRegisterLocalMachine}
              onClearDemo={handleClearDemo}
              onRestoreDemo={handleRestoreDemo}
              isBusy={busy}
            />
          )}

          {activeSection === 'devices' && (
            <DevicesSection
              devices={snapshot.devices}
              onTogglePause={handleTogglePause}
              onRevoke={handleRevokeDevice}
              isBusy={busy}
            />
          )}

          {activeSection === 'hardware' && <HardwareSection devices={snapshot.devices} />}

          {activeSection === 'network' && (
            <NetworkSection
              overview={snapshot.overview}
              devices={snapshot.devices}
              sessions={snapshot.sessions}
            />
          )}

          {activeSection === 'tasks' && (
            <TasksSection
              tasks={snapshot.tasks}
              tasksDisclaimer={snapshot.foundationNotices.tasksDisclaimer}
            />
          )}

          {activeSection === 'contributions' && (
            <ContributionsSection contributions={snapshot.contributions} />
          )}

          {activeSection === 'earnings' && (
            <EarningsSection
              ledgerEntries={snapshot.ledgerEntries}
              earningsDisclaimer={snapshot.foundationNotices.earningsDisclaimer}
            />
          )}

          {activeSection === 'settings' && (
            <SettingsSection
              settings={snapshot.settings}
              sessions={snapshot.sessions}
              onSaveSettings={handleSaveSettings}
              onRevokeDevice={handleRevokeDevice}
              isBusy={busy}
            />
          )}
        </>
      )}
    </ShellLayout>
  );
}
