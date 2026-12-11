import React from 'react';
import type { DeviceRecord } from '../../types';
import { formatDateTime, formatOriginLabel, formatRamGb } from '../../lib/formatters';
import { DataNoticeBanner } from '../../components/DataNoticeBanner';

interface HardwareSectionProps {
  devices: DeviceRecord[];
}

export function HardwareSection({ devices }: HardwareSectionProps) {
  return (
    <div className="space-y-5">
      <DataNoticeBanner
        title="Inventaire matériel strictement vérifié"
        message="Seules les caractéristiques détectées localement par l’agent sont affichées. Les valeurs non accessibles restent explicitement marquées comme non vérifiées."
      />

      {devices.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500">
          Aucun inventaire matériel disponible. Exécutez l’agent desktop sur une machine contributrice avec consentement explicite.
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {devices.map((device) => {
            const hw = device.hardware;
            if (!hw) {
              return null;
            }
            return (
              <article
                key={device.id}
                className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
              >
                <div className="flex items-start justify-between gap-4 border-b border-slate-100 pb-3">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900">{device.displayName}</h2>
                    <p className="text-xs text-slate-500 font-mono tabular-nums">
                      {device.id} · {formatOriginLabel(device.origin)} · Vérifié le {formatDateTime(hw.verifiedAt)}
                    </p>
                  </div>
                </div>

                <dl className="grid grid-cols-2 gap-4 text-sm">
                  <div>
                    <dt className="text-xs text-slate-500">Processeur</dt>
                    <dd className="font-medium text-slate-900 mt-0.5">{hw.cpuModel}</dd>
                    <dd className="text-xs text-slate-500 font-mono tabular-nums">
                      {hw.cpuCoresPhysical ? `${hw.cpuCoresPhysical} cœurs · ` : ''}
                      {hw.cpuThreadsLogical} threads · {hw.cpuArchitecture}
                    </dd>
                  </div>

                  <div>
                    <dt className="text-xs text-slate-500">Mémoire RAM</dt>
                    <dd className="font-medium text-slate-900 mt-0.5 font-mono tabular-nums">
                      {formatRamGb(hw.ramTotalMb)} totale
                    </dd>
                    <dd className="text-xs text-slate-500 font-mono tabular-nums">
                      {hw.ramAvailableMb !== null
                        ? `${formatRamGb(hw.ramAvailableMb)} disponible`
                        : 'Disponibilité instantanée non relevée'}
                    </dd>
                  </div>
                </dl>

                <div className="pt-3 border-t border-slate-100 space-y-2">
                  <p className="text-xs font-medium text-slate-500">Cartes graphiques détectées</p>
                  {hw.gpus.length === 0 ? (
                    <p className="text-xs text-slate-500">Aucun GPU dédié détecté sur cette machine.</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {hw.gpus.map((gpu) => (
                        <li
                          key={`${device.id}-gpu-${gpu.index}`}
                          className="flex items-center justify-between text-xs bg-slate-50 px-3 py-2 rounded border border-slate-100"
                        >
                          <span className="font-medium text-slate-800">
                            [{gpu.index}] {gpu.name}
                          </span>
                          <span className="text-slate-600 font-mono tabular-nums">
                            {gpu.vramMb !== null ? `${formatRamGb(gpu.vramMb)} VRAM` : 'VRAM non accessible'}
                            {gpu.driverVersion ? ` · Pilote ${gpu.driverVersion}` : ''}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
                  <span>Plafonds autorisés par le contributeur</span>
                  <span className="font-mono tabular-nums font-medium text-slate-900">
                    CPU max {hw.allowedCpuPercent}% · RAM max {hw.allowedRamPercent}% · GPU max {hw.allowedGpuPercent}%
                  </span>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
