import React from 'react';
import type { TaskRecord } from '../../types';
import { formatDateTime, formatDuration, formatOriginLabel } from '../../lib/formatters';
import { DataNoticeBanner } from '../../components/DataNoticeBanner';

interface TasksSectionProps {
  tasks: TaskRecord[];
  tasksDisclaimer: string;
}

export function TasksSection({ tasks, tasksDisclaimer }: TasksSectionProps) {
  return (
    <div className="space-y-5">
      <DataNoticeBanner
        title="Ordonnancement des tâches en attente (Foundation 01)"
        message={tasksDisclaimer}
        tone="caution"
      />

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {tasks.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            Aucune tâche préparatoire enregistrée. L’exécution de charges clientes débutera dans les phases ultérieures.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/60 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">Identifiant</th>
                  <th className="py-3 px-4">Type de tâche</th>
                  <th className="py-3 px-4">État</th>
                  <th className="py-3 px-4">Date de création</th>
                  <th className="py-3 px-4">Machine affectée</th>
                  <th className="py-3 px-4 text-right">Durée</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {tasks.map((task) => (
                  <tr key={task.id}>
                    <td className="py-3.5 px-4">
                      <p className="font-mono text-xs font-medium text-slate-900">{task.taskCode}</p>
                      <p className="text-xs text-slate-500">{formatOriginLabel(task.origin)}</p>
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono text-slate-700">{task.taskType}</td>
                    <td className="py-3.5 px-4 text-xs font-semibold text-slate-700">{task.status}</td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-600">
                      {formatDateTime(task.createdAt)}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-700">
                      {task.assignedDeviceName ?? 'Non affectée'}
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-right text-slate-600">
                      {formatDuration(task.durationSeconds)}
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
