import { useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  BotMessageSquare,
  CheckCircle2,
  FileLock2,
  Globe,
  GraduationCap,
  KeyRound,
  Link2,
  Network,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wifi,
} from 'lucide-react';
import {
  ActivityLogEntry,
  NavPage,
  SecurityScoreBreakdown,
} from '../types/security';
import { RiskIndicator } from './RiskIndicator';

interface DashboardViewProps {
  displayName: string;
  scoreBreakdown: SecurityScoreBreakdown;
  activities: ActivityLogEntry[];
  onNavigate: (page: NavPage) => void;
  onClearActivities: () => void;
}

const QUICK_TOOLS: {
  page: NavPage;
  title: string;
  description: string;
  icon: typeof ShieldAlert;
}[] = [
  {
    page: 'url-scanner',
    title: 'Phishing URL Scanner',
    description: 'Live VirusTotal URL scanning & report lookup',
    icon: Link2,
  },
  {
    page: 'file-security',
    title: 'File Security Scanner',
    description: 'SHA-256 hash lookup & consented file upload',
    icon: FileLock2,
  },
  {
    page: 'domain-checker',
    title: 'Domain Reputation',
    description: 'Check domain trust, categories & detections',
    icon: Globe,
  },
  {
    page: 'ip-checker',
    title: 'IP Reputation',
    description: 'Inspect IPv4/IPv6 ASN, country & threats',
    icon: Network,
  },
  {
    page: 'threat-detector',
    title: 'AI Threat Detector',
    description: 'Analyze SMS, emails, WhatsApp & social lures',
    icon: ShieldAlert,
  },
  {
    page: 'password-security',
    title: 'Password Security',
    description: 'Test entropy locally without storing data',
    icon: KeyRound,
  },
  {
    page: 'network-security',
    title: 'Network Security',
    description: 'Audit connection & hardening checklist',
    icon: Wifi,
  },
  {
    page: 'ai-assistant',
    title: 'AI Security Assistant',
    description: 'Ask cybersecurity questions with Gemini AI',
    icon: BotMessageSquare,
  },
  {
    page: 'learning',
    title: 'Learning Center',
    description: 'Modules & interactive safety quizzes',
    icon: GraduationCap,
  },
  {
    page: 'settings',
    title: 'Settings',
    description: 'Manage profile & privacy preferences',
    icon: Settings,
  },
];

export function DashboardView({
  displayName,
  scoreBreakdown,
  activities,
  onNavigate,
  onClearActivities,
}: DashboardViewProps) {
  const [chartMode, setChartMode] = useState<'risk' | 'tool'>('risk');
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'all' | 'threats' | 'safe'>('all');

  const totalScans = activities.length;

  const maliciousUrlsDetected = useMemo(
    () =>
      activities.filter(
        (a) =>
          a.tool === 'URL Scanner' &&
          (a.riskLevel === 'High' ||
            a.riskLevel === 'Critical' ||
            a.riskLevel === 'Medium')
      ).length,
    [activities]
  );

  const suspiciousFilesDetected = useMemo(
    () =>
      activities.filter(
        (a) =>
          (a.tool === 'File Scan' || a.tool === 'File Hash') &&
          (a.riskLevel === 'Medium' ||
            a.riskLevel === 'High' ||
            a.riskLevel === 'Critical')
      ).length,
    [activities]
  );

  const domainsAnalyzed = useMemo(
    () => activities.filter((a) => a.tool === 'Domain Check').length,
    [activities]
  );

  const ipsChecked = useMemo(
    () => activities.filter((a) => a.tool === 'IP Check').length,
    [activities]
  );

  const protectedStatus = useMemo(() => {
    if (scoreBreakdown.total >= 75) {
      return {
        label: 'Strong Posture',
        detail: 'Core browser & checklist safeguards active',
        color: 'text-[#22C55E]',
        icon: ShieldCheck,
      };
    }
    if (scoreBreakdown.total >= 45) {
      return {
        label: 'Moderate Posture',
        detail: 'Complete network checklist & learning modules',
        color: 'text-[#F59E0B]',
        icon: Activity,
      };
    }
    return {
      label: 'Needs Attention',
      detail: 'Run scans and complete security baseline steps',
      color: 'text-[#FF3030]',
      icon: AlertOctagon,
    };
  }, [scoreBreakdown.total]);

  const StatusIcon = protectedStatus.icon;

  const riskCounts = useMemo(() => {
    const safeCount = activities.filter(
      (a) => a.riskLevel === 'Safe' || a.riskLevel === 'Low'
    ).length;
    const mediumCount = activities.filter((a) => a.riskLevel === 'Medium').length;
    const highCount = activities.filter(
      (a) => a.riskLevel === 'High' || a.riskLevel === 'Critical'
    ).length;
    const unknownCount = activities.filter((a) => a.riskLevel === 'Unknown').length;
    return { safeCount, mediumCount, highCount, unknownCount };
  }, [activities]);

  const riskChartData = useMemo(() => {
    const maxVal = Math.max(
      1,
      riskCounts.safeCount,
      riskCounts.mediumCount,
      riskCounts.highCount,
      riskCounts.unknownCount
    );
    return [
      {
        label: 'High / Critical Threats',
        count: riskCounts.highCount,
        pct: Math.round((riskCounts.highCount / maxVal) * 100),
        barColor: 'bg-gradient-to-r from-[#8B0000] via-[#E50914] to-[#FF3030]',
        textColor: 'text-[#FF3030]',
      },
      {
        label: 'Medium Risk / Suspicious',
        count: riskCounts.mediumCount,
        pct: Math.round((riskCounts.mediumCount / maxVal) * 100),
        barColor: 'bg-[#F59E0B]',
        textColor: 'text-[#F59E0B]',
      },
      {
        label: 'Low Risk / Clean Checks',
        count: riskCounts.safeCount,
        pct: Math.round((riskCounts.safeCount / maxVal) * 100),
        barColor: 'bg-[#22C55E]',
        textColor: 'text-[#22C55E]',
      },
      {
        label: 'Unknown / Pending',
        count: riskCounts.unknownCount,
        pct: Math.round((riskCounts.unknownCount / maxVal) * 100),
        barColor: 'bg-[#A1A1AA]',
        textColor: 'text-[#A1A1AA]',
      },
    ];
  }, [riskCounts]);

  const toolChartData = useMemo(() => {
    const tools: ActivityLogEntry['tool'][] = [
      'URL Scanner',
      'File Scan',
      'Domain Check',
      'IP Check',
      'Threat Detector',
      'File Hash',
      'Network Check',
    ];
    const counts = tools.map((t) => ({
      label: t,
      count: activities.filter((a) => a.tool === t).length,
    }));
    const maxVal = Math.max(1, ...counts.map((c) => c.count));
    return counts.map((c) => ({
      ...c,
      pct: Math.round((c.count / maxVal) * 100),
      barColor: 'bg-gradient-to-r from-[#8B0000] via-[#E50914] to-[#FF3030]',
      textColor: 'text-[#FF3030]',
    }));
  }, [activities]);

  const filteredActivities = useMemo(() => {
    return activities.filter((item) => {
      const matchesFilter =
        riskFilter === 'all'
          ? true
          : riskFilter === 'threats'
          ? item.riskLevel === 'Medium' ||
            item.riskLevel === 'High' ||
            item.riskLevel === 'Critical'
          : item.riskLevel === 'Safe' || item.riskLevel === 'Low';

      const q = searchQuery.trim().toLowerCase();
      const matchesQuery =
        !q ||
        item.tool.toLowerCase().includes(q) ||
        item.targetSummary.toLowerCase().includes(q) ||
        item.details.toLowerCase().includes(q);

      return matchesFilter && matchesQuery;
    });
  }, [activities, riskFilter, searchQuery]);

  const activeChartSeries = chartMode === 'risk' ? riskChartData : toolChartData;

  return (
    <div className="space-y-6 animate-view-enter">
      {/* Welcome Banner */}
      <section className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 bg-gradient-to-br from-[#1C1C22] via-[#1C1C22] to-[#281115] border border-[#E50914]/35 rounded-xl p-6 shadow-[0_12px_32px_rgba(0,0,0,0.45)]">
        <div className="space-y-1.5">
          <p className="text-xs font-medium text-[#FF3030] tracking-wide">
            ThreatLens Command Center · See the Threat. Stop the Risk.
          </p>
          <h1 className="text-2xl sm:text-3xl font-semibold text-[#FFFFFF] tracking-tight">
            Welcome back, {displayName}
          </h1>
          <p className="text-sm text-[#A1A1AA] max-w-2xl leading-relaxed">
            Run live VirusTotal v3 scans on URLs, files, domains, and IP addresses, and get clear Gemini AI threat explanations across one unified platform.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('url-scanner')}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.35)] hover:shadow-[0_0_26px_rgba(229,9,20,0.5)] transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Link2 className="w-4 h-4 shrink-0" />
            <span>Scan URL</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('threat-detector')}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-[#FFFFFF] text-sm font-medium hover:border-[#E50914]/60 hover:bg-[#151518] transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ShieldAlert className="w-4 h-4 shrink-0 text-[#FF3030]" />
            <span>Analyze Message</span>
          </button>
        </div>
      </section>

      {/* Primary KPI Summary Cards */}
      <section
        aria-label="Security Metrics"
        className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4"
      >
        {/* Overall Security Score */}
        <div className="bg-gradient-to-b from-[#1C1C22] to-[#231417] border border-[#E50914]/45 rounded-xl p-4 flex flex-col justify-between gap-2.5 shadow-[0_10px_28px_rgba(0,0,0,0.38)] hover:border-[#FF3030]/70 transition-all duration-200">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#A1A1AA]">
              Security Score
            </span>
            <span className="text-[11px] font-mono tabular-nums text-[#FF3030]">
              0–100
            </span>
          </div>
          <div className="flex items-baseline gap-1.5">
            <span className="text-2xl font-semibold font-mono tabular-nums text-[#FFFFFF]">
              {scoreBreakdown.total}
            </span>
            <span className="text-xs text-[#A1A1AA] font-mono tabular-nums">
              / 100
            </span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-[#0D0D0F] overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#8B0000] via-[#E50914] to-[#FF3030] transition-all duration-300"
              style={{ width: `${scoreBreakdown.total}%` }}
            />
          </div>
        </div>

        {/* Total Scans */}
        <div className="bg-[#1C1C22] border border-[#2A2A32] hover:border-[#E50914]/40 rounded-xl p-4 flex flex-col justify-between gap-2 shadow-[0_10px_28px_rgba(0,0,0,0.35)] transition-all duration-200">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#A1A1AA]">
              Total Scans
            </span>
            <Activity className="w-4 h-4 text-[#FF3030]" aria-hidden="true" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-[#FFFFFF]">
            {totalScans}
          </div>
          <p className="text-[11px] text-[#A1A1AA]">Completed checks</p>
        </div>

        {/* Malicious URLs Detected */}
        <div className="bg-[#1C1C22] border border-[#2A2A32] hover:border-[#E50914]/40 rounded-xl p-4 flex flex-col justify-between gap-2 shadow-[0_10px_28px_rgba(0,0,0,0.35)] transition-all duration-200">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#A1A1AA]">
              Flagged URLs
            </span>
            <Link2
              className={`w-4 h-4 ${
                maliciousUrlsDetected > 0 ? 'text-[#FF3030]' : 'text-[#22C55E]'
              }`}
              aria-hidden="true"
            />
          </div>
          <div
            className={`text-2xl font-semibold font-mono tabular-nums ${
              maliciousUrlsDetected > 0 ? 'text-[#FF3030]' : 'text-[#22C55E]'
            }`}
          >
            {maliciousUrlsDetected}
          </div>
          <p className="text-[11px] text-[#A1A1AA]">Malicious / suspicious</p>
        </div>

        {/* Suspicious Files Detected */}
        <div className="bg-[#1C1C22] border border-[#2A2A32] hover:border-[#E50914]/40 rounded-xl p-4 flex flex-col justify-between gap-2 shadow-[0_10px_28px_rgba(0,0,0,0.35)] transition-all duration-200">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#A1A1AA]">
              Flagged Files
            </span>
            <FileLock2
              className={`w-4 h-4 ${
                suspiciousFilesDetected > 0 ? 'text-[#F59E0B]' : 'text-[#22C55E]'
              }`}
              aria-hidden="true"
            />
          </div>
          <div
            className={`text-2xl font-semibold font-mono tabular-nums ${
              suspiciousFilesDetected > 0 ? 'text-[#F59E0B]' : 'text-[#22C55E]'
            }`}
          >
            {suspiciousFilesDetected}
          </div>
          <p className="text-[11px] text-[#A1A1AA]">Suspicious files</p>
        </div>

        {/* Domains Analyzed */}
        <div className="bg-[#1C1C22] border border-[#2A2A32] hover:border-[#E50914]/40 rounded-xl p-4 flex flex-col justify-between gap-2 shadow-[0_10px_28px_rgba(0,0,0,0.35)] transition-all duration-200">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#A1A1AA]">
              Domains Analyzed
            </span>
            <Globe className="w-4 h-4 text-[#FF3030]" aria-hidden="true" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-[#FFFFFF]">
            {domainsAnalyzed}
          </div>
          <p className="text-[11px] text-[#A1A1AA]">Reputation lookups</p>
        </div>

        {/* IPs Checked */}
        <div className="bg-[#1C1C22] border border-[#2A2A32] hover:border-[#E50914]/40 rounded-xl p-4 flex flex-col justify-between gap-2 shadow-[0_10px_28px_rgba(0,0,0,0.35)] transition-all duration-200">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#A1A1AA]">
              IPs Checked
            </span>
            <StatusIcon
              className={`w-4 h-4 ${protectedStatus.color}`}
              aria-hidden="true"
            />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-[#FFFFFF]">
            {ipsChecked}
          </div>
          <p className={`text-[11px] truncate ${protectedStatus.color}`}>
            {protectedStatus.label}
          </p>
        </div>
      </section>

      {/* Threat Analysis Chart + Score Posture Breakdown */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-5 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-[#FFFFFF]">
                Threat Analysis Breakdown
              </h2>
              <p className="text-xs text-[#A1A1AA]">
                Live distribution based strictly on completed ThreatLens & VirusTotal scans
              </p>
            </div>
            <div
              role="group"
              aria-label="Chart breakdown mode"
              className="inline-flex items-center p-1 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] self-start"
            >
              <button
                type="button"
                onClick={() => setChartMode('risk')}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  chartMode === 'risk'
                    ? 'bg-[#E50914] text-[#FFFFFF] shadow-[0_0_12px_rgba(229,9,20,0.35)]'
                    : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
                }`}
              >
                By Risk Level
              </button>
              <button
                type="button"
                onClick={() => setChartMode('tool')}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  chartMode === 'tool'
                    ? 'bg-[#E50914] text-[#FFFFFF] shadow-[0_0_12px_rgba(229,9,20,0.35)]'
                    : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
                }`}
              >
                By Security Tool
              </button>
            </div>
          </div>

          {activities.length === 0 ? (
            <div className="py-10 text-center space-y-3 border border-dashed border-[#2A2A32] rounded-lg">
              <p className="text-sm text-[#FFFFFF]">
                No completed scans yet.
              </p>
              <p className="text-xs text-[#A1A1AA]">
                Scan a URL, file hash, domain, or IP address to populate live metrics.
              </p>
            </div>
          ) : (
            <div className="space-y-5 pt-1">
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
                  <span>Overall Scan Composition</span>
                  <span className="font-mono tabular-nums text-[#FFFFFF]">
                    {totalScans} total
                  </span>
                </div>
                <div className="h-3 w-full rounded-full bg-[#0D0D0F] overflow-hidden flex gap-0.5 p-0.5 border border-[#2A2A32]">
                  {riskCounts.highCount > 0 && (
                    <div
                      className="h-full rounded-l-full bg-gradient-to-r from-[#8B0000] to-[#FF3030] transition-all duration-300"
                      style={{
                        width: `${(riskCounts.highCount / totalScans) * 100}%`,
                      }}
                    />
                  )}
                  {riskCounts.mediumCount > 0 && (
                    <div
                      className="h-full bg-[#F59E0B] transition-all duration-300"
                      style={{
                        width: `${(riskCounts.mediumCount / totalScans) * 100}%`,
                      }}
                    />
                  )}
                  {riskCounts.safeCount > 0 && (
                    <div
                      className="h-full bg-[#22C55E] transition-all duration-300"
                      style={{
                        width: `${(riskCounts.safeCount / totalScans) * 100}%`,
                      }}
                    />
                  )}
                  {riskCounts.unknownCount > 0 && (
                    <div
                      className="h-full rounded-r-full bg-[#A1A1AA] transition-all duration-300"
                      style={{
                        width: `${(riskCounts.unknownCount / totalScans) * 100}%`,
                      }}
                    />
                  )}
                </div>
              </div>

              <div className="space-y-3.5">
                {activeChartSeries.map((row) => (
                  <div key={row.label} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-[#FFFFFF] font-medium">
                        {row.label}
                      </span>
                      <span
                        className={`font-mono tabular-nums font-medium ${row.textColor}`}
                      >
                        {row.count} {row.count === 1 ? 'scan' : 'scans'}
                      </span>
                    </div>
                    <div className="h-2.5 w-full rounded-full bg-[#0D0D0F] overflow-hidden">
                      <div
                        className={`h-full rounded-full ${row.barColor} transition-all duration-300`}
                        style={{
                          width: `${
                            row.count === 0 ? 0 : Math.max(6, row.pct)
                          }%`,
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Security Score Breakdown */}
        <div className="lg:col-span-5 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 flex flex-col justify-between space-y-5 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <div>
            <h2 className="text-lg font-semibold text-[#FFFFFF]">
              How Your Score Is Calculated
            </h2>
            <p className="text-xs text-[#A1A1AA] mt-1">
              Updates dynamically as you run real scans, harden your network, and finish training.
            </p>
          </div>

          <div className="space-y-3 divide-y divide-[#2A2A32]">
            <div className="flex items-center justify-between pt-2 first:pt-0 text-sm">
              <span className="text-[#A1A1AA]">Browser Secure Context</span>
              <span className="font-mono tabular-nums text-[#22C55E]">
                {scoreBreakdown.connectionScore} / 15
              </span>
            </div>
            <div className="flex items-center justify-between pt-3 text-sm">
              <span className="text-[#A1A1AA]">Network Safety Checklist</span>
              <span className="font-mono tabular-nums text-[#FF3030]">
                {scoreBreakdown.checklistScore} / 35
              </span>
            </div>
            <div className="flex items-center justify-between pt-3 text-sm">
              <span className="text-[#A1A1AA]">Learning & Quiz Mastery</span>
              <span className="font-mono tabular-nums text-[#FF3030]">
                {scoreBreakdown.learningScore} / 30
              </span>
            </div>
            <div className="flex items-center justify-between pt-3 text-sm">
              <span className="text-[#A1A1AA]">Active Inspection Hygiene</span>
              <span className="font-mono tabular-nums text-[#FFFFFF]">
                {scoreBreakdown.hygieneScore} / 20
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onNavigate('network-security')}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#E50914]/40 text-sm font-medium text-[#FFFFFF] hover:bg-[#E50914] hover:border-[#E50914] hover:shadow-[0_0_20px_rgba(229,9,20,0.3)] transition-all duration-150 cursor-pointer"
          >
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>Improve Score in Network Checklist</span>
          </button>
        </div>
      </section>

      {/* Quick Access Grid for All Security Tools */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold text-[#FFFFFF]">
            Quick Access Security Tools
          </h2>
          <span className="text-xs text-[#A1A1AA]">
            All {QUICK_TOOLS.length} operational modules
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
          {QUICK_TOOLS.map((tool) => {
            const Icon = tool.icon;
            return (
              <button
                key={tool.page}
                type="button"
                onClick={() => onNavigate(tool.page)}
                className="group text-left bg-[#1C1C22] border border-[#2A2A32] hover:border-[#E50914]/55 hover:bg-gradient-to-b hover:from-[#1C1C22] hover:to-[#241316] rounded-xl p-4 shadow-[0_8px_20px_rgba(0,0,0,0.28)] transition-all duration-150 flex flex-col justify-between gap-3 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E50914]"
              >
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center justify-center w-9 h-9 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] group-hover:border-[#E50914]/50 text-[#FF3030] transition-colors">
                    <Icon className="w-[18px] h-[18px]" aria-hidden="true" />
                  </span>
                  <ArrowRight
                    className="w-4 h-4 text-[#A1A1AA] group-hover:text-[#FF3030] group-hover:translate-x-0.5 transition-all"
                    aria-hidden="true"
                  />
                </div>
                <div>
                  <div className="text-sm font-semibold text-[#FFFFFF]">
                    {tool.title}
                  </div>
                  <div className="text-xs text-[#A1A1AA] mt-0.5 line-clamp-2">
                    {tool.description}
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Recent Scan History */}
      <section className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-[#FFFFFF]">
              Recent Scan History
            </h2>
            <p className="text-xs text-[#A1A1AA]">
              Audit trail of your real VirusTotal & ThreatLens inspections (passwords are never logged)
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-[#A1A1AA] absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search logs..."
                aria-label="Search recent security activities"
                className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs text-[#FFFFFF] placeholder:text-[#A1A1AA]/60 focus:outline-none focus:border-[#E50914] w-44 sm:w-52"
              />
            </div>

            <div className="inline-flex items-center p-1 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
              {(['all', 'threats', 'safe'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setRiskFilter(tab)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium capitalize transition-colors cursor-pointer ${
                    riskFilter === tab
                      ? 'bg-[#E50914] text-[#FFFFFF]'
                      : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>

            {activities.length > 0 && (
              <button
                type="button"
                onClick={onClearActivities}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs font-medium text-[#A1A1AA] hover:text-[#FF3030] hover:border-[#E50914]/50 transition-colors cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>

        {filteredActivities.length === 0 ? (
          <div className="py-10 text-center space-y-3 border border-dashed border-[#2A2A32] rounded-lg">
            <p className="text-sm font-medium text-[#FFFFFF]">
              {activities.length === 0
                ? 'No completed scans recorded yet'
                : 'No activities match your current filter'}
            </p>
            <p className="text-xs text-[#A1A1AA]">
              {activities.length === 0
                ? 'Run a live VirusTotal URL scan, file hash lookup, domain check, or IP check to record real threat intelligence.'
                : 'Try clearing the search box or switching to All.'}
            </p>
            {activities.length === 0 && (
              <button
                type="button"
                onClick={() => onNavigate('url-scanner')}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#E50914] text-[#FFFFFF] text-xs font-semibold hover:bg-[#8B0000] shadow-[0_0_16px_rgba(229,9,20,0.3)] transition-colors cursor-pointer"
              >
                <Link2 className="w-3.5 h-3.5" />
                <span>Scan Your First URL</span>
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#2A2A32] text-xs text-[#A1A1AA]">
                  <th className="py-2.5 pr-4 font-medium">Tool</th>
                  <th className="py-2.5 pr-4 font-medium">Target & Details</th>
                  <th className="py-2.5 pr-4 font-medium">Detections</th>
                  <th className="py-2.5 pr-4 font-medium">Assessment</th>
                  <th className="py-2.5 text-right font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A32]/70 text-sm">
                {filteredActivities.slice(0, 15).map((entry) => (
                  <tr
                    key={entry.id}
                    className="hover:bg-[#0D0D0F]/55 transition-colors"
                  >
                    <td className="py-3 pr-4 font-medium text-[#FFFFFF] whitespace-nowrap">
                      {entry.tool}
                    </td>
                    <td className="py-3 pr-4 max-w-md">
                      <div className="text-[#FFFFFF] truncate font-mono text-xs">
                        {entry.targetSummary}
                      </div>
                      <div className="text-xs text-[#A1A1AA] truncate mt-0.5">
                        {entry.details}
                      </div>
                    </td>
                    <td className="py-3 pr-4 font-mono tabular-nums text-xs text-[#A1A1AA] whitespace-nowrap">
                      {typeof entry.totalEngines === 'number' && entry.totalEngines > 0
                        ? `${entry.maliciousCount ?? 0} / ${entry.totalEngines}`
                        : '—'}
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <RiskIndicator level={entry.riskLevel} compact />
                    </td>
                    <td className="py-3 text-right text-xs text-[#A1A1AA] font-mono tabular-nums whitespace-nowrap">
                      {new Date(entry.timestamp).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
