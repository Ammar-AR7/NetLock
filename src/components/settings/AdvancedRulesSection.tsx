import React, { useCallback, useEffect, useState } from 'react';
import { Download, Plus, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { FeatureTooltip } from '@/components/ui/FeatureTooltip';
import { Input } from '@/components/ui/Input';
import { invokeIpc } from '@/core/ipc/client';
import { useTranslation } from '@/core/i18n/useTranslation';
import type {
  AppSettings,
  AutoRuleMatchKind,
  ConfigImportReport,
  CustomRule,
  CustomRuleDirection,
  CustomRuleProtocol,
  PublisherAutoRule,
  RuleAction,
  TelemetryCategoryState,
} from '@/types/ipc';

interface AdvancedRulesSectionProps {
  connected: boolean;
  settings: AppSettings | undefined;
  onUpdateSettings: (next: AppSettings) => void;
}

const TELEMETRY_CATS = [
  { id: 'windows_telemetry', ar: 'قياسات وتشخيصات ويندوز (Telemetry)', en: 'Windows Telemetry / DiagTrack' },
  { id: 'error_reporting', ar: 'تقارير الأخطاء (Error Reporting)', en: 'Error Reporting (Watson / OCA)' },
  { id: 'advertising', ar: 'معرفات الإعلانات والتتبع', en: 'Advertising & Tracking Pool' },
] as const;

export const AdvancedRulesSection: React.FC<AdvancedRulesSectionProps> = ({
  connected,
  settings,
  onUpdateSettings,
}) => {
  const { language } = useTranslation();
  const isAr = language === 'ar';

  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [autoRules, setAutoRules] = useState<PublisherAutoRule[]>([]);
  const [backupJson, setBackupJson] = useState('');
  const [importPreview, setImportPreview] = useState<ConfigImportReport | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  // Custom rule form
  const [crName, setCrName] = useState('');
  const [crAction, setCrAction] = useState<RuleAction>('block');
  const [crCidr, setCrCidr] = useState('');
  const [crPort, setCrPort] = useState('');
  const [crProto, setCrProto] = useState<CustomRuleProtocol>('any');
  const [crDir, setCrDir] = useState<CustomRuleDirection>('outbound');
  const [crExe, setCrExe] = useState('');

  // Auto rule form
  const [arPattern, setArPattern] = useState('');
  const [arKind, setArKind] = useState<AutoRuleMatchKind>('publisher');
  const [arAction, setArAction] = useState<RuleAction>('allow');

  const refreshRules = useCallback(async () => {
    if (!connected) return;
    try {
      const [cr, ar] = await Promise.all([
        invokeIpc({ method: 'list_custom_rules' }, 'custom_rules'),
        invokeIpc({ method: 'list_auto_rules' }, 'auto_rules'),
      ]);
      setCustomRules(cr.data);
      setAutoRules(ar.data);
    } catch {
      // ignore
    }
  }, [connected]);

  useEffect(() => {
    void refreshRules();
  }, [refreshRules]);

  const handleAddCustomRule = async () => {
    if (!connected || !crName.trim()) return;
    const rule: CustomRule = {
      id: '',
      name: crName.trim(),
      enabled: true,
      action: crAction,
      app_exe_path: crExe.trim() || null,
      remote_cidr: crCidr.trim() || null,
      remote_port_range: crPort.trim() || null,
      protocol: crProto,
      direction: crDir,
      note: null,
    };
    try {
      await invokeIpc({ method: 'upsert_custom_rule', params: { rule } }, 'custom_rule');
      setCrName('');
      setCrCidr('');
      setCrPort('');
      setCrExe('');
      setFeedback(isAr ? 'تمت إضافة القاعدة المخصصة.' : 'Custom rule added.');
      await refreshRules();
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : String(e));
    }
  };

  const handleAddAutoRule = async () => {
    if (!connected || !arPattern.trim()) return;
    const rule: PublisherAutoRule = {
      id: `ar_${Date.now()}`,
      pattern: arPattern.trim(),
      match_kind: arKind,
      action: arAction,
      enabled: true,
      note: null,
    };
    try {
      await invokeIpc({ method: 'upsert_auto_rule', params: { rule } }, 'auto_rule');
      setArPattern('');
      setFeedback(isAr ? 'تمت إضافة القاعدة التلقائية.' : 'Auto-rule added.');
      await refreshRules();
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : String(e));
    }
  };

  const handleExport = async () => {
    if (!connected) return;
    try {
      const res = await invokeIpc({ method: 'export_config' }, 'config_export');
      setBackupJson(res.data);
      const blob = new Blob([res.data], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `netlock-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setFeedback(isAr ? 'تم تصدير النسخة الاحتياطية.' : 'Backup exported.');
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : String(e));
    }
  };

  const handlePreviewImport = async () => {
    if (!connected || !backupJson.trim()) return;
    try {
      const res = await invokeIpc(
        { method: 'import_config', params: { bundle_json: backupJson, dry_run: true } },
        'config_import_result'
      );
      setImportPreview(res.data);
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : String(e));
    }
  };

  const handleApplyImport = async () => {
    if (!connected || !backupJson.trim()) return;
    try {
      const res = await invokeIpc(
        { method: 'import_config', params: { bundle_json: backupJson, dry_run: false } },
        'config_import_result'
      );
      setImportPreview(res.data);
      setFeedback(isAr ? 'تم استيراد الإعدادات والقواعد بنجاح.' : 'Backup imported successfully.');
      await refreshRules();
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div data-tour="settings-advanced-rules" className="space-y-4">
      {/* Custom IP/CIDR/Port/Protocol Rules */}
      <Card className="p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="inline-flex items-center gap-1.5 text-sm font-black">
            {isAr ? 'القواعد المخصصة (IP / CIDR / Port / Protocol)' : 'Custom IP / CIDR / Port / Protocol Rules'}
            <FeatureTooltip
              text={
                isAr
                  ? 'أضف قاعدة حظر أو سماح دقيقة لعنوان IP أو نطاق CIDR أو منفذ محدد — عامة لكل الجهاز أو لتطبيق واحد فقط.'
                  : 'Create fine-grained Allow/Block rules for specific IP/CIDR, port ranges, and protocols globally or per app.'
              }
            />
          </h3>
          <Badge variant="neutral">{customRules.length}</Badge>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <Input
            placeholder={isAr ? 'اسم القاعدة' : 'Rule name'}
            value={crName}
            onChange={(e) => setCrName(e.target.value)}
          />
          <Input
            placeholder="CIDR (e.g. 192.168.0.0/24)"
            value={crCidr}
            onChange={(e) => setCrCidr(e.target.value)}
          />
          <Input
            placeholder={isAr ? 'منفذ أو نطاق (443 أو 49152-65534)' : 'Port/range (443 or 49152-65534)'}
            value={crPort}
            onChange={(e) => setCrPort(e.target.value)}
          />
          <Input
            placeholder={isAr ? 'مسار exe (اختياري = عام)' : 'App exe path (optional = global)'}
            value={crExe}
            onChange={(e) => setCrExe(e.target.value)}
          />
          <select
            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-2 text-xs"
            value={crProto}
            onChange={(e) => setCrProto(e.target.value as CustomRuleProtocol)}
          >
            <option value="any">ANY</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <div className="flex gap-2">
            <select
              className="flex-1 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-2 text-xs"
              value={crAction}
              onChange={(e) => setCrAction(e.target.value as RuleAction)}
            >
              <option value="block">{isAr ? 'حظر' : 'Block'}</option>
              <option value="allow">{isAr ? 'سماح' : 'Allow'}</option>
            </select>
            <select
              className="flex-1 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-2 text-xs"
              value={crDir}
              onChange={(e) => setCrDir(e.target.value as CustomRuleDirection)}
            >
              <option value="outbound">{isAr ? 'صادر' : 'Out'}</option>
              <option value="both">{isAr ? 'الكل' : 'Both'}</option>
            </select>
            <Button size="xs" onClick={() => void handleAddCustomRule()} disabled={!connected || !crName.trim()}>
              <Plus className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
        {customRules.length > 0 && (
          <div className="divide-y divide-[var(--surface-border)] rounded-xl border border-[var(--surface-border)] max-h-48 overflow-y-auto">
            {customRules.map((r) => (
              <div key={r.id} className="p-2.5 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <span className="font-bold">{r.name}</span>{' '}
                  <Badge variant={r.action === 'allow' ? 'success' : 'danger'}>{r.action}</Badge>
                  <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] truncate">
                    {r.remote_cidr || '*'} • {r.remote_port_range || '*'} • {r.protocol.toUpperCase()} • {r.direction}
                    {r.app_exe_path ? ` • ${r.app_exe_path}` : ''}
                  </p>
                </div>
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={async () => {
                    await invokeIpc({ method: 'delete_custom_rule', params: { rule_id: r.id } });
                    await refreshRules();
                  }}
                >
                  <Trash2 className="w-3.5 h-3.5 text-rose-500" />
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Signed Publisher / Folder Auto-Rules */}
      <Card className="p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="inline-flex items-center gap-1.5 text-sm font-black">
            {isAr ? 'القواعد التلقائية حسب الناشر الموثّق أو المجلد' : 'Signed Publisher / Folder Auto-Rules'}
            <FeatureTooltip
              text={
                isAr
                  ? 'يطبّق السماح أو الحظر تلقائياً على أي برنامج جديد من ناشر موثّق أو داخل مجلد تحدده (مفيد مع تحديثات Discord وVS Code).'
                  : 'Automatically Allow/Block newly discovered apps from a verified publisher or install folder prefix.'
              }
            />
          </h3>
          <Badge variant="neutral">{autoRules.length}</Badge>
        </div>
        <div className="flex flex-wrap gap-2">
          <Input
            className="flex-1 min-w-[180px]"
            placeholder={isAr ? 'اسم الناشر الموثّق أو مسار مجلد' : 'Verified publisher name or folder path'}
            value={arPattern}
            onChange={(e) => setArPattern(e.target.value)}
          />
          <select
            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-2 text-xs"
            value={arKind}
            onChange={(e) => setArKind(e.target.value as AutoRuleMatchKind)}
          >
            <option value="publisher">{isAr ? 'ناشر موثّق' : 'Verified Publisher'}</option>
            <option value="folder">{isAr ? 'مجلد' : 'Folder'}</option>
          </select>
          <select
            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-2 text-xs"
            value={arAction}
            onChange={(e) => setArAction(e.target.value as RuleAction)}
          >
            <option value="allow">{isAr ? 'سماح' : 'Allow'}</option>
            <option value="block">{isAr ? 'حظر' : 'Block'}</option>
          </select>
          <Button size="xs" onClick={() => void handleAddAutoRule()} disabled={!connected || !arPattern.trim()}>
            <Plus className="w-3.5 h-3.5" />
          </Button>
        </div>
        {autoRules.length > 0 && (
          <div className="divide-y divide-[var(--surface-border)] rounded-xl border border-[var(--surface-border)] max-h-40 overflow-y-auto">
            {autoRules.map((r) => (
              <div key={r.id} className="p-2.5 flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <Badge variant={r.action === 'allow' ? 'success' : 'danger'}>{r.action}</Badge>
                  <Badge variant="neutral">{r.match_kind}</Badge>
                  <span className="font-mono truncate">{r.pattern}</span>
                </div>
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={async () => {
                    await invokeIpc({ method: 'delete_auto_rule', params: { rule_id: r.id } });
                    await refreshRules();
                  }}
                >
                  <Trash2 className="w-3.5 h-3.5 text-rose-500" />
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Opt-in Windows Telemetry / Spy Blocklist */}
      {settings && (
        <Card className="p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-500" />
              <h3 className="inline-flex items-center gap-1.5 text-sm font-black">
                {isAr ? 'قائمة حظر التتبع (اختياري — Telemetry Blocklist)' : 'Windows Telemetry / Spy Blocklist (Opt-in)'}
                <FeatureTooltip
                  text={
                    isAr
                      ? 'يحظر خوادم القياس والتتبع اختيارياً دون المساس بـ WARP أو DNS الأساسي أو DHCP أو Loopback.'
                      : 'Optionally blocks Windows telemetry IP pools without affecting WARP, DNS 53, DHCP, or Loopback.'
                  }
                />
              </h3>
            </div>
            <label className="inline-flex items-center gap-1.5 text-xs font-bold cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(settings.telemetry_blocklist_enabled)}
                onChange={(e) =>
                  onUpdateSettings({
                    ...settings,
                    telemetry_blocklist_enabled: e.target.checked,
                  })
                }
              />
              <span>{isAr ? 'تفعيل' : 'Enabled'}</span>
            </label>
          </div>
          <div className="space-y-2 text-xs">
            {TELEMETRY_CATS.map((cat) => {
              const current: TelemetryCategoryState =
                settings.telemetry_categories?.[cat.id] ?? 'ignore';
              return (
                <div key={cat.id} className="flex items-center justify-between gap-2">
                  <span>{isAr ? cat.ar : cat.en}</span>
                  <select
                    className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-1 text-xs"
                    value={current}
                    onChange={(e) =>
                      onUpdateSettings({
                        ...settings,
                        telemetry_categories: {
                          ...(settings.telemetry_categories ?? {}),
                          [cat.id]: e.target.value as TelemetryCategoryState,
                        },
                      })
                    }
                  >
                    <option value="ignore">{isAr ? 'تجاهل' : 'Ignore'}</option>
                    <option value="block">{isAr ? 'حظر' : 'Block'}</option>
                    <option value="allow">{isAr ? 'سماح' : 'Allow'}</option>
                  </select>
                </div>
              );
            })}
          </div>
        </Card>
      )}

      {/* JSON Backup Export / Import with Preview */}
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="inline-flex items-center gap-1.5 text-sm font-black">
            {isAr ? 'النسخ الاحتياطي وتصدير/استيراد القواعد (JSON)' : 'Backup & Import/Export Rules (JSON)'}
            <FeatureTooltip
              text={
                isAr
                  ? 'احفظ نسخة JSON من كل إعداداتك وقواعدك أو استوردها مع معاينة العدد قبل التطبيق.'
                  : 'Export all settings and rules as JSON, or preview and restore them on another PC.'
              }
            />
          </h3>
          <div className="flex gap-2">
            <Button size="xs" variant="outline" onClick={() => void handleExport()} disabled={!connected}>
              <Download className="w-3.5 h-3.5" />
              <span>{isAr ? 'تصدير JSON' : 'Export JSON'}</span>
            </Button>
            <Button size="xs" variant="outline" onClick={() => void handlePreviewImport()} disabled={!connected || !backupJson.trim()}>
              <Upload className="w-3.5 h-3.5" />
              <span>{isAr ? 'معاينة الاستيراد' : 'Preview Import'}</span>
            </Button>
            <Button size="xs" onClick={() => void handleApplyImport()} disabled={!connected || !backupJson.trim()}>
              <span>{isAr ? 'تطبيق الاستيراد' : 'Apply Import'}</span>
            </Button>
          </div>
        </div>
        <textarea
          dir="ltr"
          rows={4}
          value={backupJson}
          onChange={(e) => setBackupJson(e.target.value)}
          placeholder={isAr ? 'الصق ملف النسخة الاحتياطية JSON هنا أو اضغط تصدير...' : 'Paste JSON backup here or click Export...'}
          className="w-full rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2.5 text-[11px] font-mono select-text"
        />
        {importPreview && (
          <p className="text-xs font-mono text-[var(--primary-color)]">
            {importPreview.dry_run ? (isAr ? 'معاينة: ' : 'Preview: ') : (isAr ? 'تم التطبيق: ' : 'Applied: ')}
            {importPreview.summary}
          </p>
        )}
      </Card>

      {feedback && (
        <p className="text-xs font-semibold text-[var(--primary-color)]">{feedback}</p>
      )}
    </div>
  );
};
