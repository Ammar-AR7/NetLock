import React, { useId, useState } from 'react';
import {
  formatBytes,
  formatDateTimeShort,
  formatSpeedBps,
  formatTimeShort,
} from '@/core/utils/format';
import type { ThroughputPoint } from '@/core/query/useNetLockData';
import type { TrafficHistoryBucket } from '@/types/ipc';

export const DOWNLOAD_COLOR = '#10B981';
export const UPLOAD_COLOR = '#F97316';

interface LiveThroughputChartProps {
  points: ThroughputPoint[];
  locale: 'ar' | 'en';
  downloadLabel?: string;
  uploadLabel?: string;
  peakLabel?: string;
}

const LiveThroughputChartImpl: React.FC<LiveThroughputChartProps> = ({
  points,
  locale,
  downloadLabel = '↓',
  uploadLabel = '↑',
  peakLabel = 'Peak',
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const rawId = useId().replace(/:/g, '');
  const dlGradId = `nbDlFill-${rawId}`;
  const ulGradId = `nbUlFill-${rawId}`;

  const width = 640;
  const height = 210;
  const padLeft = 68;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 26;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const series =
    points.length >= 2
      ? points
      : [
          { timestamp: new Date().toISOString(), uploadBps: 0, downloadBps: 0 },
          { timestamp: new Date().toISOString(), uploadBps: 0, downloadBps: 0 },
        ];

  const maxBps = Math.max(1024, ...series.map((p) => Math.max(p.uploadBps, p.downloadBps)));

  const mapX = (idx: number) =>
    padLeft + (series.length > 1 ? (idx / (series.length - 1)) * innerW : 0);
  const mapY = (bps: number) => padTop + innerH - (bps / maxBps) * innerH;

  const dlPoints = series
    .map((p, i) => `${mapX(i).toFixed(1)},${mapY(p.downloadBps).toFixed(1)}`)
    .join(' ');
  const ulPoints = series
    .map((p, i) => `${mapX(i).toFixed(1)},${mapY(p.uploadBps).toFixed(1)}`)
    .join(' ');

  const dlArea = `${padLeft},${padTop + innerH} ${dlPoints} ${mapX(series.length - 1).toFixed(1)},${padTop + innerH}`;
  const ulArea = `${padLeft},${padTop + innerH} ${ulPoints} ${mapX(series.length - 1).toFixed(1)},${padTop + innerH}`;
  const activePoint =
    hoverIdx !== null && series[hoverIdx] ? series[hoverIdx] : series[series.length - 1];

  const yTicks = [0, 0.5, 1];
  const xGridRatios = [0, 0.25, 0.5, 0.75, 1];
  const xLabelIndices = Array.from(
    new Set([0, Math.floor((series.length - 1) / 2), series.length - 1])
  );
  const halfSlot = series.length > 1 ? innerW / (series.length - 1) / 2 : innerW / 2;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/10 px-2 py-0.5 font-mono font-bold text-emerald-500">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
            <span dir="ltr">
              {downloadLabel} {formatSpeedBps(activePoint.downloadBps)}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg bg-orange-500/10 px-2 py-0.5 font-mono font-bold text-orange-500">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
            <span dir="ltr">
              {uploadLabel} {formatSpeedBps(activePoint.uploadBps)}
            </span>
          </span>
        </div>
        <span dir="ltr" className="font-mono text-[11px] text-[var(--muted-text)]">
          {formatTimeShort(activePoint.timestamp, locale)} • {peakLabel} {formatSpeedBps(maxBps)}
        </span>
      </div>

      <div
        dir="ltr"
        className="w-full overflow-hidden rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2"
      >
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-48 block">
          <defs>
            <linearGradient id={dlGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={DOWNLOAD_COLOR} stopOpacity="0.28" />
              <stop offset="100%" stopColor={DOWNLOAD_COLOR} stopOpacity="0.02" />
            </linearGradient>
            <linearGradient id={ulGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={UPLOAD_COLOR} stopOpacity="0.2" />
              <stop offset="100%" stopColor={UPLOAD_COLOR} stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {/* Horizontal grid guidelines */}
          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padTop + innerH * (1 - ratio);
            return (
              <line
                key={`h-${ratio}`}
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="currentColor"
                strokeOpacity={ratio === 0 ? '0.2' : '0.1'}
                strokeDasharray={ratio === 0 ? undefined : '4 4'}
              />
            );
          })}

          {/* Y-axis scale labels */}
          {yTicks.map((ratio) => {
            const y = padTop + innerH * (1 - ratio);
            return (
              <text
                key={`yl-${ratio}`}
                x={padLeft - 8}
                y={y + 3}
                textAnchor="end"
                fill="currentColor"
                fillOpacity="0.65"
                fontSize="10"
                fontFamily="monospace"
              >
                {ratio === 0 ? '0' : formatSpeedBps(maxBps * ratio)}
              </text>
            );
          })}

          {/* Vertical time grid guidelines */}
          {xGridRatios.map((ratio) => {
            const x = padLeft + innerW * ratio;
            return (
              <line
                key={`v-${ratio}`}
                x1={x}
                y1={padTop}
                x2={x}
                y2={padTop + innerH}
                stroke="currentColor"
                strokeOpacity="0.08"
                strokeDasharray="3 4"
              />
            );
          })}

          {/* Bottom X-axis time markers (deduplicated for short series) */}
          {xLabelIndices.map((idx) => (
            <text
              key={`xl-${idx}`}
              x={mapX(idx)}
              y={height - 6}
              textAnchor={idx === 0 ? 'start' : idx === series.length - 1 ? 'end' : 'middle'}
              fill="currentColor"
              fillOpacity="0.6"
              fontSize="10"
              fontFamily="monospace"
            >
              {formatTimeShort(series[idx].timestamp, locale)}
            </text>
          ))}

          <polygon points={dlArea} fill={`url(#${dlGradId})`} />
          <polygon points={ulArea} fill={`url(#${ulGradId})`} />
          <polyline
            fill="none"
            stroke={DOWNLOAD_COLOR}
            strokeWidth="2.5"
            strokeLinejoin="round"
            points={dlPoints}
          />
          <polyline
            fill="none"
            stroke={UPLOAD_COLOR}
            strokeWidth="2.3"
            strokeLinejoin="round"
            points={ulPoints}
          />

          {series.map((_, i) => {
            const xStart = Math.max(padLeft, mapX(i) - halfSlot);
            const xEnd = Math.min(width - padRight, mapX(i) + halfSlot);
            return (
              <rect
                key={i}
                x={xStart}
                y={padTop}
                width={Math.max(0, xEnd - xStart)}
                height={innerH}
                fill="transparent"
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
              />
            );
          })}

          {hoverIdx !== null && series[hoverIdx] && (
            <g pointerEvents="none">
              <line
                x1={mapX(hoverIdx)}
                y1={padTop}
                x2={mapX(hoverIdx)}
                y2={padTop + innerH}
                stroke="currentColor"
                strokeOpacity="0.4"
                strokeWidth="1"
              />
              <circle
                cx={mapX(hoverIdx)}
                cy={mapY(series[hoverIdx].downloadBps)}
                r={3.8}
                fill={DOWNLOAD_COLOR}
              />
              <circle
                cx={mapX(hoverIdx)}
                cy={mapY(series[hoverIdx].uploadBps)}
                r={3.5}
                fill={UPLOAD_COLOR}
              />
            </g>
          )}
        </svg>
      </div>
    </div>
  );
};

export const LiveThroughputChart = React.memo(LiveThroughputChartImpl);

interface HistoricalUsageChartProps {
  buckets: TrafficHistoryBucket[];
  emptyLabel: string;
  hoverHintLabel: string;
  maxLabel?: string;
  locale?: 'ar' | 'en';
}

const HistoricalUsageChartImpl: React.FC<HistoricalUsageChartProps> = ({
  buckets,
  emptyLabel,
  hoverHintLabel,
  maxLabel = 'Max',
  locale = 'en',
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const items = buckets.slice(-24);

  if (items.length === 0) {
    return (
      <div className="h-48 rounded-xl border border-dashed border-[var(--surface-border)] flex items-center justify-center text-xs text-[var(--muted-text)]">
        {emptyLabel}
      </div>
    );
  }

  const maxBytes = Math.max(1024, ...items.map((b) => b.download_bytes + b.upload_bytes));
  const width = 640;
  const height = 210;
  const padLeft = 64;
  const padRight = 14;
  const padTop = 16;
  const padBottom = 26;
  const innerW = width - padLeft - padRight;
  const chartH = height - padTop - padBottom;
  const barSlot = innerW / items.length;
  const barW = Math.max(7, Math.min(26, barSlot * 0.56));
  const hovered = hoverIdx !== null ? items[hoverIdx] : null;
  const xLabelIndices = Array.from(
    new Set([0, Math.floor((items.length - 1) / 2), items.length - 1])
  );

  const formatBucketLabel = (bucket: TrafficHistoryBucket): string =>
    bucket.granularity === 'daily'
      ? formatDateTimeShort(bucket.bucket_start, locale)
      : formatTimeShort(bucket.bucket_start, locale);

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs min-h-[20px]">
        {hovered ? (
          <div dir="ltr" className="font-mono flex flex-wrap items-center gap-3">
            <span className="text-[var(--muted-text)]">
              {formatDateTimeShort(hovered.bucket_start, locale)}
            </span>
            <span className="text-emerald-500 font-bold">
              ↓ {formatBytes(hovered.download_bytes)}
            </span>
            <span className="text-orange-500 font-bold">
              ↑ {formatBytes(hovered.upload_bytes)}
            </span>
          </div>
        ) : (
          <span className="text-[var(--muted-text)]">{hoverHintLabel}</span>
        )}
        <span dir="ltr" className="font-mono text-[11px] text-[var(--muted-text)]">
          {maxLabel} {formatBytes(maxBytes)}
        </span>
      </div>

      <div
        dir="ltr"
        className="w-full overflow-hidden rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2"
      >
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-44 block">
          {/* Horizontal grid guidelines */}
          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padTop + chartH * (1 - ratio);
            return (
              <line
                key={`hh-${ratio}`}
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="currentColor"
                strokeOpacity={ratio === 0 ? '0.2' : '0.1'}
                strokeDasharray={ratio === 0 ? undefined : '4 4'}
              />
            );
          })}

          {/* Y-axis byte labels */}
          {[0, 0.5, 1].map((ratio) => {
            const y = padTop + chartH * (1 - ratio);
            return (
              <text
                key={`hyl-${ratio}`}
                x={padLeft - 8}
                y={y + 3}
                textAnchor="end"
                fill="currentColor"
                fillOpacity="0.65"
                fontSize="10"
                fontFamily="monospace"
              >
                {ratio === 0 ? '0' : formatBytes(maxBytes * ratio)}
              </text>
            );
          })}

          {/* X-axis timestamps */}
          {xLabelIndices.map((idx) => {
            const centerX = padLeft + idx * barSlot + barSlot / 2;
            return (
              <text
                key={`hxl-${idx}`}
                x={centerX}
                y={height - 6}
                textAnchor={
                  items.length === 1
                    ? 'middle'
                    : idx === 0
                      ? 'start'
                      : idx === items.length - 1
                        ? 'end'
                        : 'middle'
                }
                fill="currentColor"
                fillOpacity="0.6"
                fontSize="10"
                fontFamily="monospace"
              >
                {formatBucketLabel(items[idx])}
              </text>
            );
          })}

          {items.map((b, i) => {
            const x = padLeft + i * barSlot + (barSlot - barW) / 2;
            const rawDlH = b.download_bytes > 0 ? Math.max(2, (b.download_bytes / maxBytes) * chartH) : 0;
            const rawUlH = b.upload_bytes > 0 ? Math.max(2, (b.upload_bytes / maxBytes) * chartH) : 0;
            const combined = rawDlH + rawUlH;
            const scale = combined > chartH && combined > 0 ? chartH / combined : 1;
            const drawDlH = rawDlH * scale;
            const drawUlH = rawUlH * scale;
            const dlY = padTop + chartH - drawDlH;
            const ulY = dlY - drawUlH;
            return (
              <g
                key={`${b.bucket_start}-${i}`}
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
              >
                <rect
                  x={padLeft + i * barSlot}
                  y={padTop}
                  width={barSlot}
                  height={chartH}
                  fill="transparent"
                />
                {drawDlH > 0 && (
                  <rect
                    x={x}
                    y={dlY}
                    width={barW}
                    height={drawDlH}
                    rx={Math.min(3, drawDlH / 2)}
                    fill={DOWNLOAD_COLOR}
                    fillOpacity={hoverIdx === i ? 1 : 0.88}
                  />
                )}
                {drawUlH > 0 && (
                  <rect
                    x={x}
                    y={ulY}
                    width={barW}
                    height={drawUlH}
                    rx={Math.min(3, drawUlH / 2)}
                    fill={UPLOAD_COLOR}
                    fillOpacity={hoverIdx === i ? 1 : 0.9}
                  />
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};

export const HistoricalUsageChart = React.memo(HistoricalUsageChartImpl);
