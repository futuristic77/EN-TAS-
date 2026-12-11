'use client';

import React, { useState } from 'react';
import {
  Activity,
  Cpu,
  HardDrive,
  Layers,
  ListChecks,
  LogOut,
  Menu,
  Network,
  Settings,
  Wallet,
  X,
} from 'lucide-react';
import type { AuthUserProfile, DashboardSectionId } from '../types';

export interface NavItem {
  id: DashboardSectionId;
  label: string;
  description: string;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Vue générale', description: 'État global du réseau' },
  { id: 'devices', label: 'Machines', description: 'Nœuds contributeurs' },
  { id: 'hardware', label: 'Matériel', description: 'CPU, RAM et GPU vérifiés' },
  { id: 'network', label: 'Réseau', description: 'Sessions et disponibilité' },
  { id: 'tasks', label: 'Tâches', description: 'Structure de file préparée' },
  { id: 'contributions', label: 'Contributions', description: 'Temps et plafonds autorisés' },
  { id: 'earnings', label: 'Revenus', description: 'Journal préparatoire inactif' },
  { id: 'settings', label: 'Paramètres', description: 'Sécurité et configuration' },
];

function renderNavIcon(id: DashboardSectionId) {
  const cls = 'w-4 h-4 shrink-0';
  switch (id) {
    case 'overview':
      return <Activity className={cls} aria-hidden="true" />;
    case 'devices':
      return <HardDrive className={cls} aria-hidden="true" />;
    case 'hardware':
      return <Cpu className={cls} aria-hidden="true" />;
    case 'network':
      return <Network className={cls} aria-hidden="true" />;
    case 'tasks':
      return <ListChecks className={cls} aria-hidden="true" />;
    case 'contributions':
      return <Layers className={cls} aria-hidden="true" />;
    case 'earnings':
      return <Wallet className={cls} aria-hidden="true" />;
    case 'settings':
      return <Settings className={cls} aria-hidden="true" />;
  }
}

interface ShellLayoutProps {
  activeSection: DashboardSectionId;
  onSelectSection: (section: DashboardSectionId) => void;
  onOpenAgentDiagnostic: () => void;
  onLogout: () => void;
  currentUser: AuthUserProfile;
  demoModeActive: boolean;
  children: React.ReactNode;
}

export function ShellLayout({
  activeSection,
  onSelectSection,
  onOpenAgentDiagnostic,
  onLogout,
  currentUser,
  demoModeActive,
  children,
}: ShellLayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const currentNav = NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];

  const handleSelect = (id: DashboardSectionId) => {
    onSelectSection(id);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-900 flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:shrink-0 bg-white border-r border-slate-200">
        <div className="h-16 px-6 flex items-center border-b border-slate-200">
          <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap">
            EN-TAS
          </span>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1" aria-label="Navigation principale">
          {NAV_ITEMS.map((item) => {
            const isActive = item.id === activeSection;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors text-left whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 ${
                  isActive
                    ? 'bg-teal-50 text-teal-900'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
                aria-current={isActive ? 'page' : undefined}
              >
                {renderNavIcon(item.id)}
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-6 py-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">La puissance du collectif.</p>
          <p>Foundation 01 · Architecture socle</p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-72 max-w-[85vw] bg-white h-full flex flex-col border-r border-slate-200 z-10">
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200">
              <span className="text-base font-bold tracking-tight text-slate-900">EN-TAS</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2.5 text-slate-600 hover:text-slate-900 rounded-md"
                aria-label="Fermer le menu"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Navigation mobile">
              {NAV_ITEMS.map((item) => {
                const isActive = item.id === activeSection;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleSelect(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-3 text-sm font-medium rounded-md text-left ${
                      isActive ? 'bg-teal-50 text-teal-900' : 'text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    {renderNavIcon(item.id)}
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      ) : null}

      {/* Main Content Viewport */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 lg:h-16 bg-white border-b border-slate-200 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-700 hover:text-slate-900 rounded-md"
              aria-label="Ouvrir le menu de navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">Console</span>
              <span className="text-slate-300 hidden sm:inline" aria-hidden="true">/</span>
              <h1 className="font-semibold text-slate-900 truncate">{currentNav.label}</h1>
              {demoModeActive ? (
                <>
                  <span className="text-slate-300" aria-hidden="true">·</span>
                  <span className="text-xs text-amber-700 font-medium whitespace-nowrap">
                    Mode démo actif
                  </span>
                </>
              ) : null}
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono text-slate-700 bg-slate-100 rounded-md">
              <span>{currentUser.display_name}</span>
              <span className="text-slate-400">·</span>
              <span className="font-semibold text-teal-800">{currentUser.role}</span>
            </span>

            <button
              type="button"
              onClick={onOpenAgentDiagnostic}
              className="px-3.5 py-2 text-xs sm:text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 focus-visible:ring-offset-2"
            >
              Diagnostic agent
            </button>

            <button
              type="button"
              onClick={onLogout}
              title="Se déconnecter"
              aria-label="Se déconnecter"
              className="p-2 text-slate-600 hover:text-slate-900 border border-slate-200 hover:bg-slate-50 rounded-md transition-colors"
            >
              <LogOut className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 lg:py-8 max-w-[1320px] w-full mx-auto space-y-6">
          {children}
        </main>
      </div>
    </div>
  );
}
