import { useEffect, useMemo, useState } from 'react';
import {
  BotMessageSquare,
  LogIn,
  Menu,
  ShieldAlert,
  UserCheck,
} from 'lucide-react';
import { AiAssistantView } from './components/AiAssistantView';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { DomainCheckerView } from './components/DomainCheckerView';
import { FileSecurityView } from './components/FileSecurityView';
import { IpCheckerView } from './components/IpCheckerView';
import { LearningView } from './components/LearningView';
import { NetworkSecurityView } from './components/NetworkSecurityView';
import { PasswordSecurityView } from './components/PasswordSecurityView';
import { SettingsView } from './components/SettingsView';
import { NAV_ITEMS, Sidebar } from './components/Sidebar';
import { ThreatDetectorView } from './components/ThreatDetectorView';
import { UrlScannerView } from './components/UrlScannerView';
import {
  calculateSecurityScore,
  storageService,
} from './services/storageService';
import { fetchIntegrationStatus } from './services/virustotalApi';
import {
  ActivityLogEntry,
  ActivityTool,
  AuthSession,
  IntegrationStatus,
  NavPage,
  RiskLevel,
  UserSettings,
} from './types/security';

export default function App() {
  const [activePage, setActivePage] = useState<NavPage>('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const [settings, setSettings] = useState<UserSettings>(() =>
    storageService.getSettings()
  );
  const [authSession, setAuthSession] = useState<AuthSession | null>(() =>
    storageService.getAuthSession()
  );
  const [activities, setActivities] = useState<ActivityLogEntry[]>(() =>
    storageService.getActivities()
  );
  const [checklistIds, setChecklistIds] = useState<string[]>(() =>
    storageService.getChecklistIds()
  );
  const [completedModuleIds, setCompletedModuleIds] = useState<string[]>(() =>
    storageService.getCompletedModuleIds()
  );
  const [quizBestScore, setQuizBestScore] = useState<number>(() =>
    storageService.getQuizBestScore()
  );
  const [integrationStatus, setIntegrationStatus] =
    useState<IntegrationStatus>({
      virustotalConfigured: false,
      geminiConfigured: false,
      maxFileUploadBytes: 32 * 1024 * 1024,
      pollTimeoutMs: 25000,
    });

  useEffect(() => {
    let active = true;
    fetchIntegrationStatus()
      .then((status) => {
        if (active) setIntegrationStatus(status);
      })
      .catch(() => {
        // Keep safe unconfigured defaults if health route is unreachable
      });
    return () => {
      active = false;
    };
  }, []);

  const activeNavMeta = useMemo(() => {
    if (activePage === 'auth') {
      return { id: 'auth' as NavPage, label: 'Account & Authentication' };
    }
    return NAV_ITEMS.find((item) => item.id === activePage) ?? NAV_ITEMS[0];
  }, [activePage]);

  const effectiveDisplayName = authSession?.displayName || settings.displayName;

  const scoreBreakdown = useMemo(
    () =>
      calculateSecurityScore({
        isHttpsOrSecureContext:
          typeof window !== 'undefined' ? window.isSecureContext : true,
        checklistCount: checklistIds.length,
        completedModulesCount: completedModuleIds.length,
        quizBestScore,
        totalScans: activities.length,
      }),
    [checklistIds.length, completedModuleIds.length, quizBestScore, activities.length]
  );

  const handleLogActivity = (entry: {
    tool: ActivityTool;
    targetSummary: string;
    riskLevel: RiskLevel | 'Safe' | 'Unknown';
    details: string;
    maliciousCount?: number;
    suspiciousCount?: number;
    totalEngines?: number;
  }) => {
    if (!settings.logScanHistory) return;
    const next = storageService.addActivity(entry);
    setActivities(next);
  };

  const handleClearActivities = () => {
    setActivities(storageService.clearActivities());
  };

  const handleToggleChecklist = (id: string) => {
    setChecklistIds((prev) => {
      const next = prev.includes(id)
        ? prev.filter((item) => item !== id)
        : [...prev, id];
      storageService.saveChecklistIds(next);
      return next;
    });
  };

  const handleToggleModuleComplete = (moduleId: string) => {
    setCompletedModuleIds((prev) => {
      const next = prev.includes(moduleId)
        ? prev.filter((item) => item !== moduleId)
        : [...prev, moduleId];
      storageService.saveCompletedModuleIds(next);
      return next;
    });
  };

  const handleSaveQuizScore = (scorePercent: number) => {
    const best = storageService.saveQuizBestScore(scorePercent);
    setQuizBestScore(best);
  };

  const handleSaveSettings = (next: UserSettings) => {
    storageService.saveSettings(next);
    setSettings(next);
  };

  const handleSignIn = (session: AuthSession) => {
    storageService.saveAuthSession(session);
    setAuthSession(session);
    const updatedSettings = { ...settings, displayName: session.displayName };
    storageService.saveSettings(updatedSettings);
    setSettings(updatedSettings);
  };

  const handleSignOut = () => {
    storageService.clearAuthSession();
    setAuthSession(null);
  };

  const handleResetAllData = () => {
    storageService.resetAllData();
    setSettings(storageService.getSettings());
    setAuthSession(null);
    setActivities([]);
    setChecklistIds([]);
    setCompletedModuleIds([]);
    setQuizBestScore(0);
  };

  return (
    <div className="min-h-screen flex bg-[#0D0D0F] text-[#FFFFFF]">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        authSession={authSession}
      />

      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Workspace Header */}
        <header className="h-16 px-4 sm:px-6 border-b border-[#2A2A32] bg-[#0D0D0F]/95 backdrop-blur-xs sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-lg text-[#A1A1AA] hover:text-[#FFFFFF] hover:bg-[#1C1C22] min-h-[40px] min-w-[40px] flex items-center justify-center cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <button
                type="button"
                onClick={() => setActivePage('dashboard')}
                className="text-[#A1A1AA] hover:text-[#FFFFFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer font-medium"
              >
                ThreatLens
              </button>
              <span className="text-[#A1A1AA]/50" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-[#FFFFFF] truncate">
                {activeNavMeta.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setActivePage('auth')}
              className="hidden sm:inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-[#151518] border border-[#2A2A32] text-xs font-medium text-[#A1A1AA] hover:border-[#E50914]/50 hover:text-[#FFFFFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {authSession ? (
                <>
                  <UserCheck className="w-3.5 h-3.5 text-[#22C55E]" />
                  <span>{authSession.displayName}</span>
                </>
              ) : (
                <>
                  <LogIn className="w-3.5 h-3.5 text-[#FF3030]" />
                  <span>Sign In</span>
                </>
              )}
            </button>

            {activePage !== 'ai-assistant' ? (
              <button
                type="button"
                onClick={() => setActivePage('ai-assistant')}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#E50914] text-xs font-semibold text-[#FFFFFF] hover:bg-[#8B0000] shadow-[0_0_16px_rgba(229,9,20,0.3)] transition-all whitespace-nowrap shrink-0 cursor-pointer"
              >
                <BotMessageSquare className="w-4 h-4" />
                <span className="hidden sm:inline">Ask Security Assistant</span>
                <span className="sm:hidden">Assistant</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setActivePage('threat-detector')}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#E50914] text-xs font-semibold text-[#FFFFFF] hover:bg-[#8B0000] shadow-[0_0_16px_rgba(229,9,20,0.3)] transition-all whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldAlert className="w-4 h-4" />
                <span>Threat Detector</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {activePage === 'dashboard' && (
            <DashboardView
              displayName={effectiveDisplayName}
              scoreBreakdown={scoreBreakdown}
              activities={activities}
              onNavigate={setActivePage}
              onClearActivities={handleClearActivities}
            />
          )}

          {activePage === 'threat-detector' && (
            <ThreatDetectorView
              integrationStatus={integrationStatus}
              onLogActivity={handleLogActivity}
            />
          )}

          {activePage === 'url-scanner' && (
            <UrlScannerView
              integrationStatus={integrationStatus}
              onLogActivity={handleLogActivity}
            />
          )}

          {activePage === 'domain-checker' && (
            <DomainCheckerView
              integrationStatus={integrationStatus}
              onLogActivity={handleLogActivity}
            />
          )}

          {activePage === 'ip-checker' && (
            <IpCheckerView
              integrationStatus={integrationStatus}
              onLogActivity={handleLogActivity}
            />
          )}

          {activePage === 'password-security' && <PasswordSecurityView />}

          {activePage === 'file-security' && (
            <FileSecurityView
              integrationStatus={integrationStatus}
              onLogActivity={handleLogActivity}
            />
          )}

          {activePage === 'network-security' && (
            <NetworkSecurityView
              completedChecklistIds={checklistIds}
              onToggleChecklist={handleToggleChecklist}
              onLogActivity={handleLogActivity}
            />
          )}

          {activePage === 'ai-assistant' && (
            <AiAssistantView integrationStatus={integrationStatus} />
          )}

          {activePage === 'learning' && (
            <LearningView
              completedModuleIds={completedModuleIds}
              onToggleModuleComplete={handleToggleModuleComplete}
              quizBestScore={quizBestScore}
              onSaveQuizScore={handleSaveQuizScore}
            />
          )}

          {activePage === 'settings' && (
            <SettingsView
              settings={settings}
              integrationStatus={integrationStatus}
              activities={activities}
              onSaveSettings={handleSaveSettings}
              onResetAllData={handleResetAllData}
            />
          )}

          {activePage === 'auth' && (
            <AuthView
              authSession={authSession}
              onSignIn={handleSignIn}
              onSignOut={handleSignOut}
              onBackToDashboard={() => setActivePage('dashboard')}
            />
          )}
        </main>

        {/* Clean Branded Footer */}
        <footer className="border-t border-[#2A2A32] bg-[#151518]/60 px-4 sm:px-6 py-4">
          <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-[#A1A1AA]">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-[#FFFFFF]">ThreatLens</span>
              <span aria-hidden="true">·</span>
              <span>See the Threat. Stop the Risk.</span>
            </div>
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => setActivePage('learning')}
                className="hover:text-[#FFFFFF] transition-colors cursor-pointer"
              >
                Learning Center
              </button>
              <button
                type="button"
                onClick={() => setActivePage('settings')}
                className="hover:text-[#FFFFFF] transition-colors cursor-pointer"
              >
                Settings
              </button>
              <button
                type="button"
                onClick={() => setActivePage('auth')}
                className="hover:text-[#FFFFFF] transition-colors cursor-pointer"
              >
                {authSession ? 'Account' : 'Sign In'}
              </button>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
