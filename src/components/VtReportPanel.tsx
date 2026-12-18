import { useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  BotMessageSquare,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  HelpCircle,
  Loader2,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { explainVirusTotalWithAi } from '../services/virustotalApi';
import { VirusTotalReport, VtRiskClassification } from '../types/security';

interface VtReportPanelProps {
  report: VirusTotalReport;
  geminiConfigured: boolean;
  onRefreshPending?: () => void;
  isRefreshing?: boolean;
  extraNote?: string;
}

function RiskBadge({ risk }: { risk: VtRiskClassification }) {
  const styles: Record<
    VtRiskClassification,
    { label: string; classes: string; icon: typeof AlertOctagon }
  > = {
    'HIGH RISK': {
      label: 'HIGH RISK',
      classes: 'bg-[#E50914]/20 border-[#FF3030]/60 text-[#FF3030]',
      icon: AlertOctagon,
    },
    'MEDIUM RISK': {
      label: 'MEDIUM RISK',
      classes: 'bg-[#F59E0B]/15 border-[#F59E0B]/50 text-[#F59E0B]',
      icon: AlertTriangle,
    },
    'LOW RISK': {
      label: 'LOW RISK',
      classes: 'bg-[#22C55E]/15 border-[#22C55E]/40 text-[#22C55E]',
      icon: CheckCircle2,
    },
    UNKNOWN: {
      label: 'UNKNOWN',
      classes: 'bg-[#2A2A32] border-[#3F3F4A] text-[#A1A1AA]',
      icon: HelpCircle,
    },
  };

  const cfg = styles[risk];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold whitespace-nowrap ${cfg.classes}`}
    >
      <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

function defaultRecommendations(report: VirusTotalReport): string[] {
  if (report.riskClassification === 'HIGH RISK') {
    return [
      'Do not open, download, or interact with this target.',
      'If credentials were entered or a file was executed, reset passwords immediately and scan your device with updated endpoint antivirus.',
      'Report this indicator to your security administrator or block it in your firewall/email gateway.',
    ];
  }
  if (report.riskClassification === 'MEDIUM RISK') {
    return [
      'Treat this target with caution—one or more security vendors flagged suspicious behavior.',
      'Verify the source independently through official channels before trusting links or downloads.',
      'Avoid entering sensitive credentials or payment details unless confirmed legitimate.',
    ];
  }
  if (report.riskClassification === 'UNKNOWN') {
    return [
      'VirusTotal does not yet have a completed report for this indicator—do not assume it is safe.',
      'Wait for pending analysis to complete or verify through an independent trusted source.',
    ];
  }
  return [
    'No VirusTotal security engines flagged this indicator in the latest analysis.',
    'Zero detections reduce known risk but never guarantee absolute safety against brand-new threats.',
    'Still verify exact domain spelling and avoid sharing sensitive codes unexpectedly.',
  ];
}

export function VtReportPanel({
  report,
  geminiConfigured,
  onRefreshPending,
  isRefreshing = false,
  extraNote,
}: VtReportPanelProps) {
  const [engineFilter, setEngineFilter] = useState<'all' | 'flagged' | 'clean'>(
    'all'
  );
  const [engineQuery, setEngineQuery] = useState('');
  const [showTechnical, setShowTechnical] = useState(false);

  const [aiExplanation, setAiExplanation] = useState<string | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const filteredEngines = useMemo(() => {
    const q = engineQuery.trim().toLowerCase();
    return report.engineResults.filter((eng) => {
      const isFlagged =
        eng.category === 'malicious' || eng.category === 'suspicious';
      if (engineFilter === 'flagged' && !isFlagged) return false;
      if (engineFilter === 'clean' && isFlagged) return false;
      if (q) {
        return (
          eng.engine.toLowerCase().includes(q) ||
          eng.result.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [report.engineResults, engineFilter, engineQuery]);

  const handleExplainWithAi = async () => {
    setAiLoading(true);
    setAiError(null);
    try {
      const text = await explainVirusTotalWithAi(report);
      setAiExplanation(text);
    } catch (err) {
      setAiError(
        err instanceof Error
          ? err.message
          : 'Unable to generate AI explanation right now.'
      );
    } finally {
      setAiLoading(false);
    }
  };

  const recommendations = defaultRecommendations(report);
  const technicalEntries = Object.entries(report.technicalDetails).filter(
    ([, val]) => val !== null && val !== undefined && val !== ''
  );

  return (
    <div className="space-y-6">
      {/* Summary Header Card */}
      <div className="bg-[#1C1C22] border border-[#E50914]/35 rounded-xl p-6 space-y-5 shadow-[0_12px_30px_rgba(0,0,0,0.4)]">
        <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#2A2A32]">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#A1A1AA]">
              <span>VirusTotal API v3</span>
              <span aria-hidden="true">·</span>
              <span>Status: {report.status}</span>
              {report.lastAnalysisDate && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    Analyzed {new Date(report.lastAnalysisDate).toLocaleString()}
                  </span>
                </>
              )}
            </div>
            <h2 className="text-lg font-semibold text-[#FFFFFF] font-mono break-all">
              {report.target}
            </h2>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <RiskBadge risk={report.riskClassification} />
            {report.status !== 'completed' && onRefreshPending && (
              <button
                type="button"
                onClick={onRefreshPending}
                disabled={isRefreshing}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0D0D0F] border border-[#E50914]/50 text-xs font-medium text-[#FFFFFF] hover:bg-[#E50914] transition-colors cursor-pointer disabled:opacity-60"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`}
                />
                <span>{isRefreshing ? 'Checking...' : 'Check Status'}</span>
              </button>
            )}
          </div>
        </div>

        {/* 5 Detection Stat Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="p-3.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
            <div className="text-[11px] text-[#A1A1AA]">Total Engines</div>
            <div className="text-xl font-mono tabular-nums font-semibold text-[#FFFFFF] mt-1">
              {report.stats.totalEngines}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0D0D0F] border border-[#E50914]/40">
            <div className="text-[11px] text-[#A1A1AA]">Malicious</div>
            <div
              className={`text-xl font-mono tabular-nums font-semibold mt-1 ${
                report.stats.malicious > 0 ? 'text-[#FF3030]' : 'text-[#FFFFFF]'
              }`}
            >
              {report.stats.malicious}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0D0D0F] border border-[#F59E0B]/35">
            <div className="text-[11px] text-[#A1A1AA]">Suspicious</div>
            <div
              className={`text-xl font-mono tabular-nums font-semibold mt-1 ${
                report.stats.suspicious > 0 ? 'text-[#F59E0B]' : 'text-[#FFFFFF]'
              }`}
            >
              {report.stats.suspicious}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0D0D0F] border border-[#22C55E]/35">
            <div className="text-[11px] text-[#A1A1AA]">Harmless</div>
            <div className="text-xl font-mono tabular-nums font-semibold text-[#22C55E] mt-1">
              {report.stats.harmless}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] col-span-2 sm:col-span-1">
            <div className="text-[11px] text-[#A1A1AA]">Undetected</div>
            <div className="text-xl font-mono tabular-nums font-semibold text-[#A1A1AA] mt-1">
              {report.stats.undetected}
            </div>
          </div>
        </div>

        {/* Pending Notice if still queued/in-progress */}
        {report.status !== 'completed' && (
          <div className="flex items-start gap-2.5 p-3.5 rounded-lg bg-[#F59E0B]/10 border border-[#F59E0B]/40 text-xs text-[#F59E0B]">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              VirusTotal analysis is currently <strong>{report.status}</strong>. Security engine counts will populate once VirusTotal finishes processing—click <strong>Check Status</strong> to refresh without re-submitting.
            </p>
          </div>
        )}

        {extraNote && (
          <p className="text-xs text-[#A1A1AA] leading-relaxed">{extraNote}</p>
        )}

        {/* Contextual Metadata (Reputation, Categories, Geo/ASN, File Info) */}
        {(report.reputation !== null ||
          report.categories.length > 0 ||
          report.country ||
          report.asn ||
          report.fileType) && (
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 pt-2 border-t border-[#2A2A32] text-xs">
            {report.reputation !== null && (
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <dt className="text-[#A1A1AA]">Community Reputation</dt>
                <dd
                  className={`font-mono tabular-nums font-semibold mt-1 ${
                    report.reputation < 0
                      ? 'text-[#FF3030]'
                      : report.reputation > 0
                      ? 'text-[#22C55E]'
                      : 'text-[#FFFFFF]'
                  }`}
                >
                  {report.reputation}
                </dd>
              </div>
            )}
            {report.country && (
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <dt className="text-[#A1A1AA]">Country</dt>
                <dd className="font-mono font-semibold text-[#FFFFFF] mt-1">
                  {report.country}
                </dd>
              </div>
            )}
            {(report.asn !== null || report.asOwner || report.network) && (
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <dt className="text-[#A1A1AA]">Network / ASN</dt>
                <dd className="font-mono text-[#FFFFFF] mt-1 truncate">
                  {[
                    report.asn !== null ? `AS${report.asn}` : null,
                    report.asOwner,
                    report.network,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </dd>
              </div>
            )}
            {report.fileType && (
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <dt className="text-[#A1A1AA]">Detected File Type</dt>
                <dd className="font-mono text-[#FFFFFF] mt-1 truncate">
                  {report.fileType}
                </dd>
              </div>
            )}
            {report.categories.length > 0 && (
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] sm:col-span-2">
                <dt className="text-[#A1A1AA]">Vendor Categories</dt>
                <dd className="text-[#FFFFFF] mt-1">
                  {report.categories.join(' · ')}
                </dd>
              </div>
            )}
          </dl>
        )}
      </div>

      {/* Gemini AI Explanation + Recommendations Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Gemini AI Panel */}
        <div className="lg:col-span-7 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <BotMessageSquare className="w-4 h-4 text-[#FF3030]" />
              <h3 className="text-base font-semibold text-[#FFFFFF]">
                Gemini AI Threat Explanation
              </h3>
            </div>

            <button
              type="button"
              onClick={() => void handleExplainWithAi()}
              disabled={aiLoading || !geminiConfigured}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#E50914] text-[#FFFFFF] text-xs font-semibold hover:bg-[#8B0000] shadow-[0_0_16px_rgba(229,9,20,0.28)] disabled:opacity-50 transition-all cursor-pointer"
            >
              {aiLoading ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Analyzing Report...</span>
                </>
              ) : (
                <span>
                  {aiExplanation ? 'Regenerate Explanation' : 'Explain Results with AI'}
                </span>
              )}
            </button>
          </div>

          {!geminiConfigured && (
            <div className="flex items-start gap-2.5 p-3 rounded-lg bg-[#0D0D0F] border border-[#F59E0B]/35 text-xs text-[#F59E0B]">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                Gemini AI is not configured on the server (`GEMINI_API_KEY`). Set it in Settings &gt; Secrets to enable plain-language AI explanations of these VirusTotal findings.
              </span>
            </div>
          )}

          {aiError && (
            <div
              role="alert"
              className="flex items-start gap-2 p-3 rounded-lg bg-[#E50914]/15 border border-[#E50914]/40 text-xs text-[#FF3030]"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{aiError}</span>
            </div>
          )}

          {!aiExplanation && !aiLoading && !aiError && geminiConfigured && (
            <p className="text-xs text-[#A1A1AA] leading-relaxed">
              Click <strong>Explain Results with AI</strong> to translate this VirusTotal detection report into plain language, understand potential risks, and review practical precautions. Gemini strictly summarizes the actual backend VirusTotal response.
            </p>
          )}

          {aiExplanation && (
            <div className="p-4 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF]/90 leading-relaxed whitespace-pre-line">
              {aiExplanation}
            </div>
          )}
        </div>

        {/* Security Recommendations */}
        <div className="lg:col-span-5 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-3 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#22C55E]" />
            <h3 className="text-base font-semibold text-[#FFFFFF]">
              Security Recommendations
            </h3>
          </div>
          <ul className="space-y-2.5">
            {recommendations.map((rec, i) => (
              <li
                key={i}
                className="flex items-start gap-2 text-xs text-[#FFFFFF]/90 leading-relaxed"
              >
                <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Antivirus Engine Results Table */}
      <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-[#FFFFFF]">
              Security Engine Detections ({report.engineResults.length})
            </h3>
            <p className="text-xs text-[#A1A1AA]">
              Individual vendor verdicts returned directly by VirusTotal API v3
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#A1A1AA] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="search"
                value={engineQuery}
                onChange={(e) => setEngineQuery(e.target.value)}
                placeholder="Filter engines..."
                aria-label="Filter security engines"
                className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914] w-44"
              />
            </div>

            <div className="inline-flex items-center p-1 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'flagged', label: 'Flagged' },
                  { id: 'clean', label: 'Clean' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setEngineFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                    engineFilter === tab.id
                      ? 'bg-[#E50914] text-[#FFFFFF]'
                      : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {filteredEngines.length === 0 ? (
          <p className="text-xs text-[#A1A1AA] py-6 text-center border border-dashed border-[#2A2A32] rounded-lg">
            {report.engineResults.length === 0
              ? 'No engine results available yet.'
              : 'No engines match the selected filter.'}
          </p>
        ) : (
          <div className="overflow-x-auto max-h-80 overflow-y-auto border border-[#2A2A32] rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-[#151518] border-b border-[#2A2A32] text-[#A1A1AA]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Security Vendor</th>
                  <th className="py-2.5 px-4 font-medium">Category</th>
                  <th className="py-2.5 px-4 font-medium">Result</th>
                  <th className="py-2.5 px-4 font-medium text-right">Method</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A32]/70">
                {filteredEngines.map((eng) => {
                  const catColor =
                    eng.category === 'malicious'
                      ? 'text-[#FF3030] font-semibold'
                      : eng.category === 'suspicious'
                      ? 'text-[#F59E0B] font-semibold'
                      : eng.category === 'harmless'
                      ? 'text-[#22C55E]'
                      : 'text-[#A1A1AA]';
                  return (
                    <tr
                      key={eng.engine}
                      className="hover:bg-[#0D0D0F]/50 transition-colors"
                    >
                      <td className="py-2.5 px-4 font-medium text-[#FFFFFF]">
                        {eng.engine}
                      </td>
                      <td className={`py-2.5 px-4 capitalize ${catColor}`}>
                        {eng.category}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[#FFFFFF]/90">
                        {eng.result}
                      </td>
                      <td className="py-2.5 px-4 text-right text-[#A1A1AA]">
                        {eng.method}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Expandable Technical Details */}
        {technicalEntries.length > 0 && (
          <div className="pt-2 border-t border-[#2A2A32]">
            <button
              type="button"
              onClick={() => setShowTechnical((prev) => !prev)}
              className="inline-flex items-center gap-2 text-xs font-medium text-[#A1A1AA] hover:text-[#FFFFFF] transition-colors cursor-pointer"
            >
              {showTechnical ? (
                <ChevronUp className="w-4 h-4 text-[#FF3030]" />
              ) : (
                <ChevronDown className="w-4 h-4 text-[#FF3030]" />
              )}
              <span>
                {showTechnical ? 'Hide Technical Details' : 'Show Technical Details'}
              </span>
            </button>

            {showTechnical && (
              <dl className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                {technicalEntries.map(([key, val]) => (
                  <div
                    key={key}
                    className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]"
                  >
                    <dt className="text-[#A1A1AA] capitalize">{key}</dt>
                    <dd className="font-mono text-[#FFFFFF] break-all mt-0.5">
                      {typeof val === 'string' ? val : JSON.stringify(val)}
                    </dd>
                  </div>
                ))}
              </dl>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
