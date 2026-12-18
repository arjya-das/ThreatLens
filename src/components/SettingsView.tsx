import { FormEvent, useEffect, useState } from 'react';
import {
  AlertTriangle,
  BotMessageSquare,
  CheckCircle2,
  Download,
  Save,
  Shield,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  ActivityLogEntry,
  IntegrationStatus,
  UserSettings,
} from '../types/security';

interface SettingsViewProps {
  settings: UserSettings;
  integrationStatus: IntegrationStatus;
  activities: ActivityLogEntry[];
  onSaveSettings: (next: UserSettings) => void;
  onResetAllData: () => void;
}

export function SettingsView({
  settings,
  integrationStatus,
  activities,
  onSaveSettings,
  onResetAllData,
}: SettingsViewProps) {
  const [displayName, setDisplayName] = useState(settings.displayName);
  const [logScanHistory, setLogScanHistory] = useState(settings.logScanHistory);
  const [savedNotice, setSavedNotice] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetNotice, setResetNotice] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    setDisplayName(settings.displayName);
    setLogScanHistory(settings.logScanHistory);
  }, [settings]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const cleanName = displayName.trim();
    if (!cleanName) {
      setFormError('Display name cannot be empty.');
      return;
    }

    onSaveSettings({
      ...settings,
      displayName: cleanName,
      logScanHistory,
      geminiEndpointUrl: '',
    });
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2400);
  };

  const handleExportLogs = () => {
    const blob = new Blob([JSON.stringify(activities, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threatlens-activity-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleConfirmReset = () => {
    onResetAllData();
    setConfirmReset(false);
    setDisplayName('Alex Mercer');
    setLogScanHistory(true);
    setResetNotice(true);
    setTimeout(() => setResetNotice(false), 2600);
  };

  return (
    <div className="space-y-6 animate-view-enter max-w-4xl">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-[#FFFFFF]">Settings</h1>
        <p className="text-sm text-[#A1A1AA]">
          Manage your ThreatLens workspace profile, local privacy preferences, and verify server-side threat intelligence readiness.
        </p>
      </div>

      {/* General Preferences Form */}
      <form
        onSubmit={handleSubmit}
        className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-5 shadow-[0_10px_28px_rgba(0,0,0,0.35)]"
      >
        <div className="flex items-center gap-2 pb-3 border-b border-[#2A2A32]">
          <Shield className="w-4 h-4 text-[#FF3030]" />
          <h2 className="text-base font-semibold text-[#FFFFFF]">
            Workspace & Privacy Preferences
          </h2>
        </div>

        <div className="space-y-2 max-w-md">
          <label
            htmlFor="settings-display-name"
            className="block text-xs font-medium text-[#A1A1AA]"
          >
            Display Name
          </label>
          <input
            id="settings-display-name"
            type="text"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            maxLength={48}
            className="w-full px-3.5 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF] focus:outline-none focus:border-[#E50914]"
          />
        </div>

        {/* Toggle */}
        <div className="flex items-center justify-between p-4 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
          <div className="space-y-0.5 pr-4">
            <div className="text-sm font-medium text-[#FFFFFF]">
              Record Scan Activity Log
            </div>
            <div className="text-xs text-[#A1A1AA]">
              Log URL, domain, IP, file scan, and message checks to Dashboard history (passwords are never logged).
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={logScanHistory}
            onClick={() => setLogScanHistory((prev) => !prev)}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors ${
              logScanHistory
                ? 'bg-[#E50914] border-[#E50914]'
                : 'bg-[#2A2A32] border-[#3A3A44]'
            }`}
          >
            <span
              className={`inline-block h-5 w-5 transform rounded-full bg-[#FFFFFF] transition-transform ${
                logScanHistory ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>

        {formError && (
          <div
            role="alert"
            className="flex items-center gap-2 p-3 rounded-lg bg-[#E50914]/15 border border-[#E50914]/40 text-xs text-[#FF3030]"
          >
            <AlertTriangle className="w-4 h-4 text-[#FF3030] shrink-0" />
            <span>{formError}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_18px_rgba(229,9,20,0.3)] transition-all cursor-pointer"
          >
            <Save className="w-4 h-4" />
            <span>Save Preferences</span>
          </button>
          {savedNotice && (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#22C55E]">
              <CheckCircle2 className="w-4 h-4" />
              <span>Preferences saved</span>
            </span>
          )}
        </div>
      </form>

      {/* Server-Side Integration Status (Read-Only) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-5 space-y-2.5 shadow-[0_8px_22px_rgba(0,0,0,0.3)]">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
              <ShieldCheck className="w-4 h-4 text-[#FF3030]" />
              <span>VirusTotal API v3</span>
            </div>
            <span
              className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                integrationStatus.virustotalConfigured
                  ? 'bg-[#22C55E]/15 text-[#22C55E]'
                  : 'bg-[#E50914]/15 text-[#FF3030]'
              }`}
            >
              {integrationStatus.virustotalConfigured
                ? 'Configured'
                : 'Not Configured'}
            </span>
          </div>
          <p className="text-xs text-[#A1A1AA] leading-relaxed">
            Live URL, file, domain, and IP reputation requests run exclusively on the backend Express proxy using the server-side{' '}
            <code className="text-[#FFFFFF]">VIRUSTOTAL_API_KEY</code> secret.
          </p>
        </div>

        <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-5 space-y-2.5 shadow-[0_8px_22px_rgba(0,0,0,0.3)]">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
              <BotMessageSquare className="w-4 h-4 text-[#FF3030]" />
              <span>Gemini AI Analysis</span>
            </div>
            <span
              className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                integrationStatus.geminiConfigured
                  ? 'bg-[#22C55E]/15 text-[#22C55E]'
                  : 'bg-[#F59E0B]/15 text-[#F59E0B]'
              }`}
            >
              {integrationStatus.geminiConfigured
                ? 'Configured'
                : 'Not Configured'}
            </span>
          </div>
          <p className="text-xs text-[#A1A1AA] leading-relaxed">
            AI explanations and message inspection run through server-side routes using{' '}
            <code className="text-[#FFFFFF]">GEMINI_API_KEY</code> so credentials are never exposed in browser bundles.
          </p>
        </div>
      </div>

      {/* Data Export & Reset */}
      <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
        <h2 className="text-base font-semibold text-[#FFFFFF]">
          Data Management
        </h2>
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleExportLogs}
            disabled={activities.length === 0}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs font-medium text-[#FFFFFF] hover:border-[#E50914]/50 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <Download className="w-4 h-4" />
            <span>Export Activity Log (JSON)</span>
          </button>

          {!confirmReset ? (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs font-medium text-[#FF3030] hover:border-[#E50914]/60 transition-colors cursor-pointer"
            >
              <Trash2 className="w-4 h-4" />
              <span>Reset All Local Data</span>
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleConfirmReset}
                className="px-3.5 py-2 rounded-lg bg-[#E50914] text-[#FFFFFF] text-xs font-semibold hover:bg-[#8B0000] transition-colors cursor-pointer"
              >
                Confirm Clear Everything
              </button>
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="px-3.5 py-2 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs text-[#A1A1AA] hover:text-[#FFFFFF] transition-colors cursor-pointer"
              >
                Cancel
              </button>
            </div>
          )}

          {resetNotice && (
            <span className="text-xs text-[#22C55E] font-medium">
              All local history and progress cleared.
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
