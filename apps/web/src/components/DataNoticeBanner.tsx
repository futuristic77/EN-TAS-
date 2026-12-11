import React from 'react';
import { Info } from 'lucide-react';

interface DataNoticeBannerProps {
  title: string;
  message: string;
  tone?: 'neutral' | 'caution';
  action?: React.ReactNode;
}

export function DataNoticeBanner({
  title,
  message,
  tone = 'neutral',
  action,
}: DataNoticeBannerProps) {
  const surfaceClass =
    tone === 'caution'
      ? 'bg-amber-50/70 border-amber-200 text-amber-950'
      : 'bg-slate-50 border-slate-200 text-slate-800';

  return (
    <div
      className={`flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-5 py-4 border rounded-lg ${surfaceClass}`}
      role="status"
    >
      <div className="flex items-start gap-3 min-w-0">
        <Info className="w-4 h-4 mt-0.5 shrink-0 text-slate-600" aria-hidden="true" />
        <div className="space-y-0.5 min-w-0">
          <p className="text-sm font-semibold tracking-tight">{title}</p>
          <p className="text-xs leading-relaxed text-slate-600">{message}</p>
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
