'use client';

import React, { useEffect, useState } from 'react';
import { ShellLayout } from '../../components/ShellLayout';
import { useDashboardSnapshot } from '../../hooks/useDashboard';
import { entasApi, setApiAccessToken, setUnauthorizedHandler } from '../../lib/api-client';
import type {
  AuthTokenResponse,
  AuthUserProfile,
  DashboardSectionId,
  LocalDiagnosticReport,
  NetworkSettings,
} from '../../types';
import { AgentDiagnosticPanel } from './AgentDiagnosticPanel';
import { AuthGate } from './AuthGate';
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
  const [currentUser, setCurrentUser] = useState<AuthUserProfile | null>(null);
  const {
    snapshot,
    setSnapshot,
    loading,
    error: loadError,
    refresh: loadSnapshot,
  } = useDashboardSnapshot(currentUser !== null);

  const [showDiagnosticPanel, setShowDiagnosticPanel] = useState(false);
  const [localReport, setLocalReport] = useState<LocalDiagnosticReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setCurrentUser(null);
      setSnapshot(null);
      setActionError('Session expirée ou invalide. Veuillez vous reconnecter.');
    });
    return () => setUnauthorizedHandler(null);
  }, [setSnapshot]);

  const handleAuthenticated = (auth: AuthTokenResponse) => {
    setApiAccessToken(auth.access_token);
    setCurrentUser(auth.user);
    setActionError(null);
    setStatusMessage(`Connecté en tant que ${auth.user.display_name} (${auth.user.role}).`);
  };

  const handleLogout = () => {
    setApiAccessToken(null);
    setCurrentUser(null);
    setSnapshot(null);
    setStatusMessage(null);
    setActionError(null);
  };

  if (currentUser === null) {
    return <AuthGate onAuthenticated={handleAuthenticated} />;
  }

  const canManage = currentUser.role === 'admin' || currentUser.role === 'operator';
  const errorMessage = actionError ?? loadError;

  const handleTogglePause = async (deviceId: string) => {
    setBusy(true);
    setActionError(null);
    try {
      const res = await entasApi.toggleDevicePause(deviceId);
      setSnapshot(res.snapshot);
      setStatusMessage('État de la machine mis à jour.');
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : 'Impossible de modifier l’état de la machine.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setBusy(true);
    setActionError(null);
    try {
      const res = await entasApi.revokeDevice(deviceId);
      setSnapshot(res.snapshot);
      setStatusMessage('Session de l’agent révoquée.');
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : 'Impossible de révoquer la session.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleClearDemo = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const next = await entasApi.clearDemoData();
      setSnapshot(next);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Échec du masquage des données démo.');
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreDemo = async () => {
    setBusy(true);
    setActionError(null);
    try {
      const next = await entasApi.restoreDemoData();
      setSnapshot(next);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Échec de la restauration démo.');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSettings = async (updated: Partial<NetworkSettings>) => {
    setBusy(true);
    setActionError(null);
    setStatusMessage(null);
    try {
      const next = await entasApi.updateSettings(updated);
      setSnapshot(next);
      setStatusMessage('Paramètres réseau mis à jour.');
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Échec de l’enregistrement.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <ShellLayout
      activeSection={activeSection}
      onSelectSection={setActiveSection}
      onOpenAgentDiagnostic={() => setShowDiagnosticPanel((prev) => !prev)}
      onLogout={handleLogout}
      currentUser={currentUser}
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

      {showDiagnosticPanel ? (
        <AgentDiagnosticPanel
          onReportImported={(report) => {
            setLocalReport(report);
            setShowDiagnosticPanel(false);
            setActiveSection('overview');
            setStatusMessage(
              `Rapport client "${report.hostname}" importé localement dans votre navigateur.`
            );
          }}
          onClose={() => setShowDiagnosticPanel(false)}
        />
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
              canManageDemo={canManage}
              onClearDemo={handleClearDemo}
              onRestoreDemo={handleRestoreDemo}
              isBusy={busy}
            />
          )}

          {activeSection === 'devices' && (
            <DevicesSection
              devices={snapshot.devices}
              canManageDevices={canManage}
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
              canManageSettings={canManage}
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
