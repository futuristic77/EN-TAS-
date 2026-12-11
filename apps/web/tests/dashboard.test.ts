import { describe, expect, it } from 'vitest';
import {
  formatDeviceStatusLabel,
  formatDuration,
  formatOriginLabel,
  formatRamGb,
} from '../src/lib/formatters';
import { NAV_ITEMS } from '../src/components/ShellLayout';
import type { WalletLedgerEntry } from '../../../packages/shared-types/src/index';

describe('EN-TAS Web Formatters, Navigation & Domain Contracts', () => {
  it('exposes all 8 required Foundation 01 administration sections', () => {
    const ids = NAV_ITEMS.map((item) => item.id);
    expect(ids).toEqual([
      'overview',
      'devices',
      'hardware',
      'network',
      'tasks',
      'contributions',
      'earnings',
      'settings',
    ]);
  });

  it('formats memory in gigabytes cleanly and rejects unverified values', () => {
    expect(formatRamGb(16384)).toBe('16.0 Go');
    expect(formatRamGb(null)).toBe('Non vérifié');
    expect(formatRamGb(0)).toBe('Non vérifié');
  });

  it('formats durations into human-readable units', () => {
    expect(formatDuration(null)).toBe('—');
    expect(formatDuration(45)).toBe('45s');
    expect(formatDuration(125)).toBe('2m 05s');
    expect(formatDuration(3665)).toBe('1h 01m');
  });

  it('distinguishes demo data from verified local diagnostics', () => {
    expect(formatOriginLabel('demo')).toBe('Données de démonstration');
    expect(formatOriginLabel('local_diagnostic')).toBe('Diagnostic local vérifié');
    expect(formatOriginLabel('live_agent')).toBe('Agent connecté');
  });

  it('maps device statuses to French labels with accessible color classes', () => {
    expect(formatDeviceStatusLabel('online').label).toBe('Connectée');
    expect(formatDeviceStatusLabel('revoked').label).toBe('Révoquée');
    expect(formatDeviceStatusLabel('paused').label).toBe('En pause');
  });

  it('enforces non-real financial value in Foundation 01 ledger type', () => {
    const entry: WalletLedgerEntry = {
      id: 'l-1',
      userId: null,
      deviceId: null,
      entryType: 'payout_disabled',
      amountDisplay: '0,00',
      currencyCode: 'NONE',
      createdAt: new Date().toISOString(),
      description: 'Placeholder Foundation 01',
      isRealFinancialValue: false,
    };
    expect(entry.isRealFinancialValue).toBe(false);
  });
});
