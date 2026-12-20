import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  BadgeCheck,
  Compass,
  FolderTree,
  RefreshCw,
  Search,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { Input } from '@/components/ui/Input';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  useHostStatusQuery,
  useLazyAppIcon,
  useNetLockMutations,
  useSnapshotQuery,
} from '@/core/query/useNetLockData';
import { formatIconSrc } from '@/core/utils/format';
import type { AppExecutable, AppFamily, DiscoverySource, RuleAction } from '@/types/ipc';

const INITIAL_VISIBLE_COUNT = 50;
const LOAD_MORE_STEP = 50;

interface DiscoveryExeCardProps {
  family: AppFamily;
  exe: AppExecutable;
  selected: boolean;
  connected: boolean;
  busy: boolean;
  sourceLabelText: string;
  allowExeBtn: string;
  blockExeBtn: string;
  onSelect: (familyId: string) => void;
  onSetRule: (exeId: string, action: RuleAction) => void;
}

const DiscoveryExeCard: React.FC<DiscoveryExeCardProps> = React.memo(
  ({
    family,
    exe,
    selected,
    connected,
    busy,
    sourceLabelText,
    allowExeBtn,
    blockExeBtn,
    onSelect,
    onSetRule,
  }) => {
    const rawIcon = useLazyAppIcon(exe.id, exe.icon_base64 || family.icon_base64);
    const iconSrc = formatIconSrc(rawIcon);

    return (
      <Card
        role="button"
        tabIndex={0}
        aria-pressed={selected}
        onClick={() => onSelect(family.id)}
        onKeyDown={(e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onSelect(family.id);
          }
        }}
        className={`p-3.5 cursor-pointer transition-all outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary-color)] ${
          selected ? 'border-[var(--primary-color)] ring-1 ring-[var(--primary-color)]/40' : ''
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0 flex-1">
            {iconSrc ? (
              <img
                src={iconSrc}
                alt={exe.name}
                loading="lazy"
                className="w-9 h-9 rounded-xl object-contain bg-slate-500/10 p-1 shrink-0"
              />
            ) : (
              <div className="w-9 h-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center font-black text-xs shrink-0">
                {exe.name.trim().charAt(0).toUpperCase() || 'A'}
              </div>
            )}
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-bold text-sm truncate">{exe.name}</span>
                {exe.publisher_verified && (
                  <BadgeCheck className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                )}
                <Badge variant="neutral" className="text-[10px]">
                  {sourceLabelText}
                </Badge>
              </div>
              <p
                dir="ltr"
                title={exe.exe_path}
                className="text-[11px] font-mono text-[var(--muted-text)] truncate mt-0.5 select-text"
              >
                {exe.exe_path}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <Button
              size="xs"
              variant="success"
              disabled={!connected || busy}
              onClick={(e) => {
                e.stopPropagation();
                onSetRule(exe.id, 'allow');
              }}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{allowExeBtn}</span>
            </Button>
            <Button
              size="xs"
              variant="danger"
              disabled={!connected || busy}
              onClick={(e) => {
                e.stopPropagation();
                onSetRule(exe.id, 'block');
              }}
            >
              <ShieldBan className="w-3.5 h-3.5" />
              <span>{blockExeBtn}</span>
            </Button>
          </div>
        </div>
      </Card>
    );
  }
);
DiscoveryExeCard.displayName = 'DiscoveryExeCard';

export const DiscoveryPage: React.FC = () => {
  const { t } = useTranslation();
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const { scanApps, setFamilyRule, setExecutableRule } = useNetLockMutations();

  const [search, setSearch] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'all' | DiscoverySource>('all');
  const [selectedFamilyId, setSelectedFamilyId] = useState<string | null>(null);
  const [visibleCount, setVisibleCount] = useState(INITIAL_VISIBLE_COUNT);
  const sentinelRef = useRef<HTMLDivElement | null>(null);

  const families = snapshotQuery.data?.families ?? [];

  useEffect(() => {
    setVisibleCount(INITIAL_VISIBLE_COUNT);
  }, [search, sourceFilter]);

  const flatEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list: Array<{ family: AppFamily; exe: AppExecutable }> = [];
    for (const fam of families) {
      for (const exe of fam.executables) {
        if (sourceFilter !== 'all' && exe.discovery_source !== sourceFilter) continue;
        if (
          q &&
          !exe.name.toLowerCase().includes(q) &&
          !exe.exe_path.toLowerCase().includes(q) &&
          !(exe.publisher?.toLowerCase().includes(q) ?? false) &&
          !fam.name.toLowerCase().includes(q)
        ) {
          continue;
        }
        list.push({ family: fam, exe });
      }
    }
    return list;
  }, [families, search, sourceFilter]);

  const visibleEntries = useMemo(
    () => flatEntries.slice(0, visibleCount),
    [flatEntries, visibleCount]
  );
  const hasMore = visibleEntries.length < flatEntries.length;

  useEffect(() => {
    if (!hasMore) return;
    const node = sentinelRef.current;
    if (!node || typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisibleCount((curr) => Math.min(flatEntries.length, curr + LOAD_MORE_STEP));
        }
      },
      { rootMargin: '220px' }
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [hasMore, flatEntries.length]);

  const selectedFamily = useMemo(() => {
    if (selectedFamilyId) {
      const found = families.find((f) => f.id === selectedFamilyId);
      if (found) return found;
    }
    return flatEntries[0]?.family ?? null;
  }, [families, flatEntries, selectedFamilyId]);

  const sourceTabs: Array<{ id: 'all' | DiscoverySource; label: string }> = [
    { id: 'all', label: t.sourceAll },
    { id: 'running_process', label: t.sourceRunning },
    { id: 'start_menu', label: t.sourceStartMenu },
    { id: 'program_files', label: t.sourceProgramFiles },
    { id: 'registry_uninstall', label: t.sourceRegistry },
    { id: 'windows_service', label: t.sourceServices },
    { id: 'manual', label: t.sourceManual },
  ];

  const sourceLabel = (src: DiscoverySource): string =>
    sourceTabs.find((tab) => tab.id === src)?.label ?? src;

  const actionLabel = (action: RuleAction): string => {
    if (action === 'allow') return t.allow;
    if (action === 'block') return t.block;
    return t.inherit;
  };

  const discoveryError = scanApps.error || setFamilyRule.error || setExecutableRule.error;

  return (
    <div className="space-y-4 min-w-0">
      <PageIntroBanner
        title={t.pageIntroDiscoveryTitle}
        description={t.pageIntroDiscoveryDesc}
        icon={Compass}
      />
      {discoveryError && (
        <div
          dir="ltr"
          className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs font-mono text-rose-500 break-all select-text"
        >
          {discoveryError instanceof Error ? discoveryError.message : String(discoveryError)}
        </div>
      )}
      {/* Header & Deep Scan Trigger */}
      <Card data-tour="discovery-header" className="p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0 flex-1">
            <div className="w-10 h-10 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
              <Compass className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h2 className="text-base font-bold">{t.discoveryTitle}</h2>
              <p className="text-xs text-[var(--muted-text)] mt-0.5 leading-relaxed">
                {t.discoverySubtitle}
              </p>
            </div>
          </div>

          <Button
            variant="primary"
            size="md"
            disabled={!connected || scanApps.isPending}
            onClick={() => scanApps.mutate(true)}
          >
            <RefreshCw className={`w-4 h-4 ${scanApps.isPending ? 'animate-spin' : ''}`} />
            <span>{scanApps.isPending ? t.scanning : t.scanNow}</span>
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-3 pt-1">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-4 h-4 text-[var(--muted-text)] absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.searchAppsPlaceholder}
              className="ps-9"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {sourceTabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSourceFilter(tab.id)}
                className={`px-2.5 py-1 rounded-full text-xs font-bold border transition-all ${
                  sourceFilter === tab.id
                    ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent'
                    : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>
      </Card>

      {/* Discovery List + Family Dependency Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <div className="lg:col-span-7 space-y-2 min-w-0">
          {flatEntries.length === 0 ? (
            <Card className="p-8 text-center text-sm text-[var(--muted-text)]">
              {t.noAppsMatch}
            </Card>
          ) : (
            <>
              <div className="flex items-center justify-between px-1 text-[11px] font-semibold text-[var(--muted-text)]">
                <span>
                  {t.showingCountOfTotal
                    .replace('{shown}', String(visibleEntries.length))
                    .replace('{total}', String(flatEntries.length))}
                </span>
              </div>

              {visibleEntries.map(({ family, exe }) => (
                <DiscoveryExeCard
                  key={exe.id}
                  family={family}
                  exe={exe}
                  selected={selectedFamily?.id === family.id}
                  connected={connected}
                  busy={setExecutableRule.isPending}
                  sourceLabelText={sourceLabel(exe.discovery_source)}
                  allowExeBtn={t.allowExeBtn}
                  blockExeBtn={t.blockExeBtn}
                  onSelect={setSelectedFamilyId}
                  onSetRule={(exeId, action) =>
                    setExecutableRule.mutate({ exe_id: exeId, action })
                  }
                />
              ))}

              {hasMore && (
                <div ref={sentinelRef} className="pt-2 flex justify-center">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      setVisibleCount((curr) =>
                        Math.min(flatEntries.length, curr + LOAD_MORE_STEP)
                      )
                    }
                  >
                    <span>
                      {t.loadMoreBtn} ({flatEntries.length - visibleEntries.length})
                    </span>
                  </Button>
                </div>
              )}
            </>
          )}
        </div>

        {/* Sticky Dependency Preview Card */}
        <div data-tour="discovery-preview" className="lg:col-span-5 lg:sticky lg:top-4 min-w-0">
          <Card className="p-4 sm:p-5 space-y-3">
            <div className="flex items-center gap-2">
              <FolderTree className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
              <h3 className="text-sm font-bold">{t.dependencyPreview}</h3>
            </div>

            {selectedFamily ? (
              <div className="space-y-3">
                <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-sm truncate">{selectedFamily.name}</span>
                    <Badge variant={selectedFamily.action === 'allow' ? 'success' : 'danger'}>
                      {actionLabel(selectedFamily.action)}
                    </Badge>
                  </div>
                  <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] break-all select-text">
                    {selectedFamily.install_root}
                  </p>
                  <p className="text-xs text-[var(--muted-text)]">
                    {selectedFamily.publisher || t.unsignedApp}
                  </p>
                </div>

                <div className="space-y-1.5 max-h-64 overflow-y-auto pe-1">
                  {selectedFamily.executables.map((member) => (
                    <div
                      key={member.id}
                      className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="font-semibold truncate">{member.name}</p>
                        <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)] truncate select-text">
                          {member.exe_path}
                        </p>
                      </div>
                      <Badge
                        variant={
                          member.action === 'allow'
                            ? 'success'
                            : member.action === 'block'
                              ? 'danger'
                              : 'neutral'
                        }
                      >
                        {actionLabel(member.action)}
                      </Badge>
                    </div>
                  ))}
                </div>

                <div className="flex items-center gap-2 pt-1">
                  <Button
                    variant="success"
                    size="sm"
                    className="flex-1"
                    disabled={!connected || setFamilyRule.isPending}
                    onClick={() =>
                      setFamilyRule.mutate({ family_id: selectedFamily.id, action: 'allow' })
                    }
                  >
                    <ShieldCheck className="w-4 h-4" />
                    <span>{t.allowFamilyBtn}</span>
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    className="flex-1"
                    disabled={!connected || setFamilyRule.isPending}
                    onClick={() =>
                      setFamilyRule.mutate({ family_id: selectedFamily.id, action: 'block' })
                    }
                  >
                    <ShieldBan className="w-4 h-4" />
                    <span>{t.block}</span>
                  </Button>
                </div>
              </div>
            ) : (
              <p className="text-xs text-[var(--muted-text)]">{t.noAppsMatch}</p>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
};
