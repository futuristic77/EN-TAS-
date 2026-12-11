'use client';

import React, { useEffect, useState } from 'react';
import { Lock, ShieldCheck, UserPlus } from 'lucide-react';
import { entasApi } from '../../lib/api-client';
import type { AuthTokenResponse, BootstrapStatusResponse } from '../../types';

interface AuthGateProps {
  onAuthenticated: (auth: AuthTokenResponse) => void;
}

type AuthTab = 'login' | 'register' | 'bootstrap';

export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const [tab, setTab] = useState<AuthTab>('login');
  const [bootstrapStatus, setBootstrapStatus] = useState<BootstrapStatusResponse | null>(null);
  const [serviceStatus, setServiceStatus] = useState<string>('Vérification du service…');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [registerRole, setRegisterRole] = useState<'contributor' | 'viewer'>('contributor');
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.allSettled([entasApi.getHealth(), entasApi.getBootstrapStatus()]).then(
      ([healthRes, bootRes]) => {
        if (!active) return;
        if (healthRes.status === 'fulfilled') {
          setServiceStatus(`Service actif · ${healthRes.value.service} (${healthRes.value.version})`);
        } else {
          setServiceStatus('Service backend injoignable');
        }
        if (bootRes.status === 'fulfilled') {
          setBootstrapStatus(bootRes.value);
        }
      }
    );
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      let auth: AuthTokenResponse;
      if (tab === 'login') {
        auth = await entasApi.login({ email, password });
      } else if (tab === 'register') {
        auth = await entasApi.register({
          email,
          displayName,
          password,
          role: registerRole,
        });
      } else {
        auth = await entasApi.bootstrapAdmin({
          email,
          displayName,
          password,
          bootstrapToken,
        });
      }
      onAuthenticated(auth);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Échec de l’authentification.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex flex-col justify-center py-12 px-4 sm:px-6">
      <div className="max-w-md w-full mx-auto space-y-6">
        <div className="text-center space-y-2">
          <p className="text-xs font-mono uppercase tracking-wider text-teal-800 font-semibold">
            EN-TAS · Foundation 01
          </p>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
            Console d’infrastructure distribuée
          </h1>
          <p className="text-sm text-slate-600">
            La puissance du collectif. Authentification requise pour consulter les machines et journaux.
          </p>
          <p className="text-xs font-mono text-slate-500">{serviceStatus}</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5 shadow-xs">
          <div className="flex border-b border-slate-200 gap-2">
            <button
              type="button"
              onClick={() => {
                setTab('login');
                setError(null);
              }}
              className={`pb-2.5 px-2 text-sm font-medium border-b-2 transition-colors ${
                tab === 'login'
                  ? 'border-teal-700 text-teal-900'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              Connexion
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('register');
                setError(null);
              }}
              className={`pb-2.5 px-2 text-sm font-medium border-b-2 transition-colors ${
                tab === 'register'
                  ? 'border-teal-700 text-teal-900'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              Inscription
            </button>
            {bootstrapStatus && !bootstrapStatus.admin_bootstrapped ? (
              <button
                type="button"
                onClick={() => {
                  setTab('bootstrap');
                  setError(null);
                }}
                className={`pb-2.5 px-2 text-sm font-medium border-b-2 transition-colors ${
                  tab === 'bootstrap'
                    ? 'border-teal-700 text-teal-900'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                Init. Admin
              </button>
            ) : null}
          </div>

          {error ? (
            <div
              role="alert"
              className="px-3.5 py-2.5 text-xs text-red-900 bg-red-50 border border-red-200 rounded-md"
            >
              {error}
            </div>
          ) : null}

          {tab === 'bootstrap' ? (
            <div className="px-3.5 py-2.5 text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded-md space-y-1">
              <p className="font-semibold">Initialisation unique du premier administrateur</p>
              <p>
                {bootstrapStatus?.http_bootstrap_configured
                  ? 'Exige le jeton serveur ENTAS_BOOTSTRAP_TOKEN configuré côté backend.'
                  : bootstrapStatus?.preview_claim_open
                    ? 'Aperçu local uniquement : réclamation initiale unique disponible tant qu’aucun administrateur n’existe.'
                    : 'Jeton ENTAS_BOOTSTRAP_TOKEN non configuré sur FastAPI — utilisez le CLI serveur : python -m app.cli bootstrap-admin.'}
              </p>
            </div>
          ) : null}

          <form onSubmit={handleSubmit} className="space-y-4">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Adresse e-mail</span>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operateur@exemple.org"
                autoComplete="email"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
              />
            </label>

            {tab !== 'login' ? (
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700">Nom affiché</span>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Nom ou pseudonyme"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
                />
              </label>
            ) : null}

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">
                Mot de passe {tab === 'bootstrap' ? '(12 caractères min.)' : '(8 caractères min.)'}
              </span>
              <input
                type="password"
                required
                minLength={tab === 'bootstrap' ? 12 : 8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={tab === 'login' ? 'current-password' : 'new-password'}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
              />
            </label>

            {tab === 'register' ? (
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700">Rôle demandé</span>
                <select
                  value={registerRole}
                  onChange={(e) => setRegisterRole(e.target.value as 'contributor' | 'viewer')}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
                >
                  <option value="contributor">Contributeur (consultation flotte)</option>
                  <option value="viewer">Lecteur (lecture seule)</option>
                </select>
              </label>
            ) : null}

            {tab === 'bootstrap' && !bootstrapStatus?.preview_claim_open ? (
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700">
                  Jeton d’initialisation serveur (ENTAS_BOOTSTRAP_TOKEN)
                </span>
                <input
                  type="password"
                  required
                  minLength={16}
                  value={bootstrapToken}
                  onChange={(e) => setBootstrapToken(e.target.value)}
                  placeholder="Jeton secret configuré côté backend"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
                />
              </label>
            ) : null}

            <button
              type="submit"
              disabled={
                submitting ||
                (tab === 'bootstrap' &&
                  !bootstrapStatus?.http_bootstrap_configured &&
                  !bootstrapStatus?.preview_claim_open)
              }
              className="w-full py-2.5 px-4 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 disabled:opacity-60 rounded-md flex items-center justify-center gap-2 transition-colors"
            >
              {tab === 'login' ? (
                <>
                  <Lock className="w-4 h-4" aria-hidden="true" />
                  <span>{submitting ? 'Connexion…' : 'Se connecter'}</span>
                </>
              ) : tab === 'register' ? (
                <>
                  <UserPlus className="w-4 h-4" aria-hidden="true" />
                  <span>{submitting ? 'Création…' : 'Créer un compte'}</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                  <span>{submitting ? 'Initialisation…' : 'Initialiser le compte administrateur'}</span>
                </>
              )}
            </button>
          </form>
        </div>

        <p className="text-center text-xs text-slate-500">
          Le jeton de session est conservé uniquement en mémoire pendant l’onglet actif (jamais en localStorage).
        </p>
      </div>
    </div>
  );
}
