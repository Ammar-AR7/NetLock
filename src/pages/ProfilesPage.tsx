import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Layers,
  Plus,
  RotateCcw,
  Save,
  Shield,
  Trash2,
  Wifi,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { Input } from '@/components/ui/Input';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import { Switch } from '@/components/ui/Switch';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  useHostStatusQuery,
  useNetLockMutations,
  useSnapshotQuery,
} from '@/core/query/useNetLockData';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import { bytesToGb, formatBytes, gbToBytes } from '@/core/utils/format';
import { pickPrimaryNetwork, sortNetworksByPriority } from '@/core/utils/network';
import {
  DEFAULT_UNKNOWN_NETWORK_PROFILE_ID,
  type ActiveNetworkInfo,
  type FirewallMode,
  type NetworkAdapterKind,
  type NetworkProfile,
  type QuotaAction,
  type QuotaPeriod,
} from '@/types/ipc';

const FALLBACK_DEFAULT_PROFILE: NetworkProfile = {
  id: DEFAULT_UNKNOWN_NETWORK_PROFILE_ID,
  name: 'Default Policy (New / Unknown Networks)',
  is_default_unknown_policy: true,
  adapter_guid: null,
  ssid: null,
  adapter_kind: 'other',
  auto_switch_mode: 'whitelist_guard',
  ask_to_connect_enabled: true,
  update_block_enabled: false,
  quota_enabled: false,
  quota_period: 'daily',
  quota_limit_bytes: 5 * 1024 * 1024 * 1024,
  quota_action: 'ask_cut_continue',
  quota_cut_active: false,
  quota_continued_until: null,
  bytes_used_today: 0,
  bytes_used_month: 0,
  last_connected_at: null,
};

interface ProfileEditorModalProps {
  profile: NetworkProfile;
  activeNetworks: ActiveNetworkInfo[];
  busy: boolean;
  connected: boolean;
  errorMsg: string | null;
  onClose: () => void;
  onSave: (profile: NetworkProfile) => void;
}

const ProfileEditorModal: React.FC<ProfileEditorModalProps> = ({
  profile,
  activeNetworks,
  busy,
  connected,
  errorMsg,
  onClose,
  onSave,
}) => {
  const { t } = useTranslation();
  const [draft, setDraft] = useState<NetworkProfile>({ ...profile });
  const [quotaGb, setQuotaGb] = useState<string>(String(bytesToGb(profile.quota_limit_bytes) || 5));

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div className="w-full max-w-lg rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-5 shadow-2xl space-y-4 max-h-[90vh] overflow-y-auto">
        <h3 className="text-base font-bold">
          {draft.is_default_unknown_policy ? t.newNetworkCardTitle : draft.name}
        </h3>

        <div className="space-y-3 text-xs">
          {!draft.is_default_unknown_policy && (
            <>
              {activeNetworks.length > 0 && (
                <div>
                  <label className="block font-semibold mb-1">{t.bindActiveAdapterLabel}</label>
                  <select
                    value={draft.adapter_guid ?? ''}
                    onChange={(e) => {
                      const chosen = activeNetworks.find((n) => n.adapter_guid === e.target.value);
                      if (chosen) {
                        setDraft({
                          ...draft,
                          adapter_guid: chosen.adapter_guid,
                          ssid: chosen.ssid ?? draft.ssid,
                          adapter_kind: chosen.kind,
                          name: draft.name || chosen.ssid || chosen.friendly_name,
                        });
                      } else {
                        setDraft({ ...draft, adapter_guid: null });
                      }
                    }}
                    className="w-full h-10 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 text-xs font-semibold"
                  >
                    <option value="">{t.customManualLabel}</option>
                    {activeNetworks.map((n) => (
                      <option key={n.adapter_guid} value={n.adapter_guid}>
                        {n.ssid || n.friendly_name} ({n.kind})
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block font-semibold mb-1">{t.profileNameLabel}</label>
                  <Input
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  />
                </div>
                <div>
                  <label className="block font-semibold mb-1">{t.ssidInterfaceLabel}</label>
                  <Input
                    dir="ltr"
                    value={draft.ssid ?? ''}
                    onChange={(e) => setDraft({ ...draft, ssid: e.target.value || null })}
                    placeholder="Home Wi-Fi"
                  />
                </div>
                <div>
                  <label className="block font-semibold mb-1">{t.adapterKindLabel}</label>
                  <select
                    value={draft.adapter_kind}
                    onChange={(e) =>
                      setDraft({ ...draft, adapter_kind: e.target.value as NetworkAdapterKind })
                    }
                    className="w-full h-10 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 text-xs font-semibold"
                  >
                    <option value="wifi">Wi-Fi</option>
                    <option value="ethernet">Ethernet</option>
                    <option value="vpn">VPN / WARP</option>
                    <option value="mobile">Mobile Hotspot</option>
                    <option value="other">Other</option>
                  </select>
                </div>
              </div>
            </>
          )}

          <div>
            <label className="block font-semibold mb-1.5">{t.autoSwitchMode}</label>
            <select
              value={draft.auto_switch_mode ?? ''}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  auto_switch_mode: (e.target.value || null) as FirewallMode | null,
                })
              }
              className="w-full h-10 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-3 text-xs font-semibold"
            >
              <option value="">{t.noModeOverride}</option>
              <option value="whitelist_guard">{t.modeWhitelistGuard}</option>
              <option value="monitor_only">{t.modeMonitorOnly}</option>
              <option value="paused">{t.modePaused}</option>
            </select>
          </div>

          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3">
            <span className="font-semibold">{t.askToConnectToggle}</span>
            <Switch
              checked={draft.ask_to_connect_enabled}
              onChange={(v) => setDraft({ ...draft, ask_to_connect_enabled: v })}
            />
          </div>

          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3">
            <span className="font-semibold">{t.updateBlockToggle}</span>
            <Switch
              checked={draft.update_block_enabled}
              activeColor="#EF4444"
              onChange={(v) => setDraft({ ...draft, update_block_enabled: v })}
            />
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] p-3 space-y-3">
            <div className="flex items-center justify-between gap-3">
              <span className="font-semibold">{t.quotaToggle}</span>
              <Switch
                checked={draft.quota_enabled}
                onChange={(v) => setDraft({ ...draft, quota_enabled: v })}
              />
            </div>

            {draft.quota_enabled && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-2 border-t border-[var(--surface-border)]">
                <div>
                  <label className="block font-semibold mb-1">{t.quotaPeriod}</label>
                  <select
                    value={draft.quota_period}
                    onChange={(e) =>
                      setDraft({ ...draft, quota_period: e.target.value as QuotaPeriod })
                    }
                    className="w-full h-10 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 text-xs font-semibold"
                  >
                    <option value="daily">{t.quotaDaily}</option>
                    <option value="monthly">{t.quotaMonthly}</option>
                  </select>
                </div>

                <div>
                  <label className="block font-semibold mb-1">{t.quotaLimitGb}</label>
                  <Input
                    dir="ltr"
                    type="number"
                    min={0.1}
                    step={0.5}
                    value={quotaGb}
                    onChange={(e) => setQuotaGb(e.target.value)}
                  />
                </div>

                <div>
                  <label className="block font-semibold mb-1">{t.quotaAction}</label>
                  <select
                    value={draft.quota_action}
                    onChange={(e) =>
                      setDraft({ ...draft, quota_action: e.target.value as QuotaAction })
                    }
                    className="w-full h-10 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 text-xs font-semibold"
                  >
                    <option value="ask_cut_continue">{t.quotaAskCutContinue}</option>
                    <option value="auto_cut">{t.quotaAutoCut}</option>
                  </select>
                </div>
              </div>
            )}
          </div>
        </div>

        {!connected && (
          <p className="text-[11px] font-semibold text-amber-500">
            {t.serviceDisconnectedTitle}
          </p>
        )}
        {errorMsg && (
          <p dir="ltr" className="text-[11px] font-mono text-rose-500 break-all">
            {errorMsg}
          </p>
        )}

        <div className="flex items-center justify-end gap-2 pt-2">
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
            {t.cancel}
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={!connected || busy}
            onClick={() =>
              onSave({
                ...draft,
                quota_limit_bytes: gbToBytes(Number(quotaGb) || 5),
              })
            }
          >
            <Save className="w-3.5 h-3.5" />
            <span>{t.saveProfile}</span>
          </Button>
        </div>
      </div>
    </div>
  );
};

export const ProfilesPage: React.FC = () => {
  const { t } = useTranslation();
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const { upsertNetworkProfile, deleteNetworkProfile } = useNetLockMutations();

  const [editing, setEditing] = useState<NetworkProfile | null>(null);

  const profiles = snapshotQuery.data?.network_profiles ?? [FALLBACK_DEFAULT_PROFILE];
  const defaultUnknown = useMemo(
    () =>
      profiles.find(
        (p) => p.is_default_unknown_policy || p.id === DEFAULT_UNKNOWN_NETWORK_PROFILE_ID
      ) ?? FALLBACK_DEFAULT_PROFILE,
    [profiles]
  );
  const knownProfiles = useMemo(
    () =>
      profiles.filter(
        (p) => !p.is_default_unknown_policy && p.id !== DEFAULT_UNKNOWN_NETWORK_PROFILE_ID
      ),
    [profiles]
  );

  const openNewProfile = () => {
    const telemetryNets = useTelemetryStore.getState().activeNetworks;
    const availableNets =
      telemetryNets.length > 0 ? telemetryNets : (snapshotQuery.data?.active_networks ?? []);
    const activeNet = pickPrimaryNetwork(availableNets);
    const id = `prof_${Date.now()}`;
    setEditing({
      id,
      name: activeNet?.ssid || activeNet?.friendly_name || 'Office / Mobile Network',
      is_default_unknown_policy: false,
      adapter_guid: activeNet?.adapter_guid ?? null,
      ssid: activeNet?.ssid ?? null,
      adapter_kind: (activeNet?.kind ?? 'wifi') as NetworkAdapterKind,
      auto_switch_mode: 'whitelist_guard',
      ask_to_connect_enabled: true,
      update_block_enabled: false,
      quota_enabled: true,
      quota_period: 'daily',
      quota_limit_bytes: 5 * 1024 * 1024 * 1024,
      quota_action: 'ask_cut_continue',
      quota_cut_active: false,
      quota_continued_until: null,
      bytes_used_today: 0,
      bytes_used_month: 0,
      last_connected_at: null,
    });
  };

  return (
    <div className="space-y-4 min-w-0">
      <PageIntroBanner
        title={t.pageIntroProfilesTitle}
        description={t.pageIntroProfilesDesc}
        icon={Layers}
      />
      <Card data-tour="profiles-header" className="p-4 sm:p-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0 flex-1">
          <div className="w-10 h-10 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
            <Layers className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-base font-bold">{t.profilesTitle}</h2>
            <p className="text-xs text-[var(--muted-text)] mt-0.5">{t.profilesSubtitle}</p>
          </div>
        </div>
        <Button variant="primary" size="sm" onClick={openNewProfile}>
          <Plus className="w-4 h-4" />
          <span>{t.addProfileBtn}</span>
        </Button>
      </Card>

      {/* Default Unknown Network Policy Card */}
      <Card data-tour="profiles-default" className="p-4 sm:p-5 border-[var(--primary-color)]/40 bg-[var(--primary-soft)]/30 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0 flex-1">
            <div className="w-9 h-9 rounded-xl bg-[var(--primary-color)] text-[var(--color-primary-foreground)] flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="text-sm font-bold">{t.newNetworkCardTitle}</h3>
                <Badge variant="primary">{defaultUnknown.auto_switch_mode ?? t.noModeOverride}</Badge>
              </div>
              <p className="text-xs text-[var(--muted-text)] mt-0.5">{t.newNetworkCardDesc}</p>
            </div>
          </div>

          <Button size="sm" variant="outline" onClick={() => setEditing(defaultUnknown)}>
            {t.saveProfile}
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Badge variant={defaultUnknown.ask_to_connect_enabled ? 'info' : 'neutral'}>
            Ask-to-Connect: {defaultUnknown.ask_to_connect_enabled ? 'ON' : 'OFF'}
          </Badge>
          <Badge variant={defaultUnknown.update_block_enabled ? 'danger' : 'neutral'}>
            Update Block: {defaultUnknown.update_block_enabled ? 'ON' : 'OFF'}
          </Badge>
          <Badge variant={defaultUnknown.quota_enabled ? 'warning' : 'neutral'}>
            Quota:{' '}
            {defaultUnknown.quota_enabled
              ? `${bytesToGb(defaultUnknown.quota_limit_bytes)} GB (${defaultUnknown.quota_period})`
              : 'OFF'}
          </Badge>
        </div>
      </Card>

      {/* Known Profiles List */}
      <div className="space-y-2.5">
        <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--muted-text)] px-1">
          {t.knownProfilesTitle} ({knownProfiles.length})
        </h3>

        {knownProfiles.length === 0 ? (
          <Card className="p-6 text-center text-xs text-[var(--muted-text)]">
            {t.newNetworkCardDesc}
          </Card>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {knownProfiles.map((prof) => {
              const used =
                prof.quota_period === 'daily' ? prof.bytes_used_today : prof.bytes_used_month;
              const pct =
                prof.quota_limit_bytes > 0
                  ? Math.min(100, Math.round((used / prof.quota_limit_bytes) * 100))
                  : 0;
              return (
                <Card key={prof.id} className="p-4 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Wifi className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
                      <div className="min-w-0">
                        <h4 className="font-bold text-sm truncate">{prof.name}</h4>
                        <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] truncate">
                          {prof.ssid || prof.adapter_guid || prof.adapter_kind}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <Button size="xs" variant="outline" onClick={() => setEditing(prof)}>
                        {t.editBtn}
                      </Button>
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={!connected || deleteNetworkProfile.isPending}
                        onClick={() => deleteNetworkProfile.mutate(prof.id)}
                      >
                        <Trash2 className="w-3.5 h-3.5 text-rose-500" />
                      </Button>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {prof.auto_switch_mode && (
                      <Badge variant="primary">{prof.auto_switch_mode}</Badge>
                    )}
                    {prof.ask_to_connect_enabled && <Badge variant="info">Ask-to-Connect</Badge>}
                    {prof.update_block_enabled && <Badge variant="danger">Update Block</Badge>}
                  </div>

                  {prof.quota_enabled && (
                    <div className="space-y-1.5 pt-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-[var(--muted-text)]">
                          {t.quotaUsedLabel} ({prof.quota_period})
                        </span>
                        <span dir="ltr" className="font-mono font-bold">
                          {formatBytes(used)} / {formatBytes(prof.quota_limit_bytes)} ({pct}%)
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-slate-500/15 overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all ${
                            pct >= 95 ? 'bg-rose-500' : pct >= 75 ? 'bg-amber-500' : 'bg-emerald-500'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  )}

                  {prof.quota_cut_active && (
                    <div className="flex items-center justify-between gap-2 rounded-xl bg-rose-500/10 border border-rose-500/30 p-2.5 text-xs">
                      <span className="inline-flex items-center gap-1.5 text-rose-500 font-bold">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        {t.quotaCutBanner}
                      </span>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={!connected}
                        onClick={() =>
                          upsertNetworkProfile.mutate({
                            ...prof,
                            quota_cut_active: false,
                            quota_continued_until: new Date(
                              Date.now() + 60 * 60 * 1000
                            ).toISOString(),
                          })
                        }
                      >
                        <RotateCcw className="w-3 h-3" />
                        <span>{t.resetQuotaCut}</span>
                      </Button>
                    </div>
                  )}
                </Card>
              );
            })}
          </div>
        )}
      </div>

      {editing && (
        <ProfileEditorModal
          profile={editing}
          activeNetworks={sortNetworksByPriority(
            useTelemetryStore.getState().activeNetworks.length > 0
              ? useTelemetryStore.getState().activeNetworks
              : (snapshotQuery.data?.active_networks ?? [])
          )}
          busy={upsertNetworkProfile.isPending}
          connected={connected}
          errorMsg={
            upsertNetworkProfile.error
              ? upsertNetworkProfile.error instanceof Error
                ? upsertNetworkProfile.error.message
                : String(upsertNetworkProfile.error)
              : null
          }
          onClose={() => setEditing(null)}
          onSave={(updated) => {
            upsertNetworkProfile.mutate(updated, {
              onSuccess: () => setEditing(null),
            });
          }}
        />
      )}
    </div>
  );
};
