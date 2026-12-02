export function formatBytes(bytes: number, decimals = 1): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, idx);
  return `${val.toFixed(idx === 0 ? 0 : decimals)} ${units[idx]}`;
}

export function formatSpeedBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 KB/s';
  const kbps = bps / 1024;
  if (kbps < 1024) {
    return `${kbps >= 100 ? kbps.toFixed(0) : kbps.toFixed(1)} KB/s`;
  }
  const mbps = kbps / 1024;
  return `${mbps.toFixed(2)} MB/s`;
}

export function formatTimeShort(iso: string, locale: 'ar' | 'en'): string {
  try {
    const d = new Date(iso);
    return new Intl.DateTimeFormat(locale === 'ar' ? 'ar-SA' : 'en-US', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(d);
  } catch {
    return iso;
  }
}

export function formatDateTimeShort(iso: string, locale: 'ar' | 'en'): string {
  try {
    const d = new Date(iso);
    return new Intl.DateTimeFormat(locale === 'ar' ? 'ar-SA' : 'en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(d);
  } catch {
    return iso;
  }
}

export function bytesToGb(bytes: number): number {
  return Number((bytes / (1024 * 1024 * 1024)).toFixed(2));
}

export function gbToBytes(gb: number): number {
  if (!Number.isFinite(gb) || gb <= 0) return 0;
  return Math.round(gb * 1024 * 1024 * 1024);
}

export function formatIconSrc(iconBase64: string | null | undefined): string | null {
  if (!iconBase64) return null;
  const trimmed = iconBase64.trim();
  if (!trimmed) return null;
  return trimmed.startsWith('data:') ? trimmed : `data:image/png;base64,${trimmed}`;
}

export function formatDurationSpan(ms: number, locale: 'ar' | 'en'): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return locale === 'ar' ? 'أقل من دقيقة' : '< 1m';
  }
  const totalMinutes = Math.max(1, Math.round(ms / 60_000));
  const days = Math.floor(totalMinutes / (60 * 24));
  const hours = Math.floor((totalMinutes % (60 * 24)) / 60);
  const mins = totalMinutes % 60;

  if (locale === 'ar') {
    const parts: string[] = [];
    if (days > 0) parts.push(`${days} يوم`);
    if (hours > 0) parts.push(`${hours} س`);
    if (mins > 0 && days === 0) parts.push(`${mins} د`);
    return parts.join(' و ') || '1 د';
  }
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (mins > 0 && days === 0) parts.push(`${mins}m`);
  return parts.join(' ') || '1m';
}
