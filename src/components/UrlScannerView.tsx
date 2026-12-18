import { FormEvent, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Globe,
  Info,
  Link2,
  Loader2,
  RotateCcw,
  SearchCheck,
} from 'lucide-react';
import {
  ApiClientError,
  checkAnalysisStatus,
  lookupUrlReport,
  scanUrlWithVirusTotal,
} from '../services/virustotalApi';
import {
  ActivityTool,
  IntegrationStatus,
  RiskLevel,
  VirusTotalReport,
} from '../types/security';
import { VtReportPanel } from './VtReportPanel';

interface UrlScannerViewProps {
  integrationStatus: IntegrationStatus;
  onLogActivity: (entry: {
    tool: ActivityTool;
    targetSummary: string;
    riskLevel: RiskLevel | 'Safe' | 'Unknown';
    details: string;
    maliciousCount?: number;
    suspiciousCount?: number;
    totalEngines?: number;
  }) => void;
}

function mapVtRiskToActivity(
  risk: VirusTotalReport['riskClassification']
): RiskLevel | 'Safe' | 'Unknown' {
  if (risk === 'HIGH RISK') return 'High';
  if (risk === 'MEDIUM RISK') return 'Medium';
  if (risk === 'LOW RISK') return 'Safe';
  return 'Unknown';
}

export function UrlScannerView({
  integrationStatus,
  onLogActivity,
}: UrlScannerViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [loadingMode, setLoadingMode] = useState<'scan' | 'lookup' | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [report, setReport] = useState<VirusTotalReport | null>(null);

  const validateUrlInput = (raw: string): string | null => {
    const trimmed = raw.trim();
    if (!trimmed) return 'Please enter a website URL to scan.';
    if (/\s/.test(trimmed)) return 'URLs cannot contain spaces.';
    const candidate = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return 'Only HTTP and HTTPS URLs are supported.';
      }
      if (
        !parsed.hostname ||
        (!parsed.hostname.includes('.') && !parsed.hostname.includes(':'))
      ) {
        return 'Please enter a valid public domain name or IP-based URL (e.g., https://example.com).';
      }
      return null;
    } catch {
      return 'Invalid URL format. Example: https://example.com/login';
    }
  };

  const logReport = (res: VirusTotalReport, actionLabel: string) => {
    onLogActivity({
      tool: 'URL Scanner',
      targetSummary: res.target,
      riskLevel: mapVtRiskToActivity(res.riskClassification),
      details: `${actionLabel} · ${res.stats.malicious} malicious, ${res.stats.suspicious} suspicious across ${res.stats.totalEngines} engines`,
      maliciousCount: res.stats.malicious,
      suspiciousCount: res.stats.suspicious,
      totalEngines: res.stats.totalEngines,
    });
  };

  const handleScanLive = async (e: FormEvent) => {
    e.preventDefault();
    const validationError = validateUrlInput(urlInput);
    if (validationError) {
      setError(validationError);
      return;
    }

    setError(null);
    setInfoMessage(null);
    setReport(null);
    setIsLoading(true);
    setLoadingMode('scan');

    try {
      const res = await scanUrlWithVirusTotal(urlInput.trim());
      setReport(res);
      if (res.status === 'completed') {
        logReport(res, 'VirusTotal live URL scan');
      } else {
        setInfoMessage(
          'VirusTotal accepted the URL and is still processing engines. Click Check Status below to retrieve the completed report.'
        );
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to scan URL with VirusTotal.'
      );
    } finally {
      setIsLoading(false);
      setLoadingMode(null);
    }
  };

  const handleLookupExisting = async () => {
    const validationError = validateUrlInput(urlInput);
    if (validationError) {
      setError(validationError);
      return;
    }

    setError(null);
    setInfoMessage(null);
    setReport(null);
    setIsLoading(true);
    setLoadingMode('lookup');

    try {
      const res = await lookupUrlReport(urlInput.trim());
      setReport(res);
      logReport(res, 'VirusTotal existing URL report');
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        setInfoMessage(
          'No existing VirusTotal report was found for this URL. Click "Scan URL (Live)" to submit it for real-time analysis.'
        );
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to look up existing VirusTotal report.'
        );
      }
    } finally {
      setIsLoading(false);
      setLoadingMode(null);
    }
  };

  const handleRefreshPending = async () => {
    if (!report?.analysisId) return;
    setIsRefreshing(true);
    setError(null);
    try {
      const updated = await checkAnalysisStatus(
        report.analysisId,
        'url',
        report.target
      );
      setReport(updated);
      if (updated.status === 'completed') {
        setInfoMessage(null);
        logReport(updated, 'VirusTotal URL scan completed');
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to check pending analysis status.'
      );
    } finally {
      setIsRefreshing(false);
    }
  };

  const handleScanAnother = () => {
    setUrlInput('');
    setReport(null);
    setError(null);
    setInfoMessage(null);
  };

  return (
    <div className="space-y-6 animate-view-enter">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            Phishing URL Scanner
          </h1>
          <p className="text-sm text-[#A1A1AA]">
            Submit URLs for live VirusTotal API v3 analysis or retrieve existing multi-engine reputation reports.
          </p>
        </div>

        {report && (
          <button
            type="button"
            onClick={handleScanAnother}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1C1C22] border border-[#2A2A32] text-xs font-medium text-[#FFFFFF] hover:border-[#E50914]/50 transition-colors self-start cursor-pointer whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5 text-[#FF3030]" />
            <span>Scan Another URL</span>
          </button>
        )}
      </div>

      {/* Missing VirusTotal API Key Warning */}
      {!integrationStatus.virustotalConfigured && (
        <div
          role="alert"
          className="flex items-start gap-3 p-4 rounded-xl bg-[#E50914]/15 border border-[#E50914]/50 text-xs text-[#FFFFFF]"
        >
          <AlertTriangle className="w-4 h-4 text-[#FF3030] shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            <span className="font-semibold text-[#FF3030]">
              VirusTotal API Not Configured:
            </span>{' '}
            Set <code className="font-mono text-[#FFFFFF]">VIRUSTOTAL_API_KEY</code> on the server (Settings &gt; Secrets) to enable live URL scanning and reputation lookups. ThreatLens will never display simulated scan results.
          </p>
        </div>
      )}

      {/* Input Form */}
      <form
        onSubmit={handleScanLive}
        className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]"
      >
        <div className="space-y-2">
          <label
            htmlFor="phishing-url-input"
            className="block text-xs font-medium text-[#A1A1AA]"
          >
            Target URL
          </label>
          <div className="flex flex-col lg:flex-row gap-3">
            <div className="relative flex-1">
              <Link2
                className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                id="phishing-url-input"
                type="text"
                value={urlInput}
                onChange={(e) => {
                  setUrlInput(e.target.value);
                  if (error) setError(null);
                  if (infoMessage) setInfoMessage(null);
                }}
                placeholder="https://example.com/account-verify"
                className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm font-mono text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
              />
            </div>

            <div className="flex flex-wrap sm:flex-nowrap gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => void handleLookupExisting()}
                disabled={isLoading || !integrationStatus.virustotalConfigured}
                className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-[#FFFFFF] text-sm font-medium hover:border-[#E50914]/55 disabled:opacity-50 transition-all whitespace-nowrap cursor-pointer"
              >
                {loadingMode === 'lookup' ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin text-[#FF3030]" />
                    <span>Checking...</span>
                  </>
                ) : (
                  <>
                    <SearchCheck className="w-4 h-4 text-[#FF3030]" />
                    <span>Check Existing Report</span>
                  </>
                )}
              </button>

              <button
                type="submit"
                disabled={isLoading || !integrationStatus.virustotalConfigured}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.32)] disabled:opacity-50 transition-all whitespace-nowrap cursor-pointer"
              >
                {loadingMode === 'scan' ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Scanning URL...</span>
                  </>
                ) : (
                  <>
                    <Globe className="w-4 h-4" />
                    <span>Scan URL (Live)</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-center gap-2 p-3 rounded-lg bg-[#E50914]/15 border border-[#E50914]/40 text-xs text-[#FF3030]"
          >
            <AlertCircle className="w-4 h-4 shrink-0 text-[#FF3030]" />
            <span>{error}</span>
          </div>
        )}

        {infoMessage && (
          <div className="flex items-center gap-2 p-3 rounded-lg bg-[#0D0D0F] border border-[#F59E0B]/40 text-xs text-[#F59E0B]">
            <Info className="w-4 h-4 shrink-0" />
            <span>{infoMessage}</span>
          </div>
        )}
      </form>

      {/* Loading Indicator */}
      {isLoading && (
        <div className="bg-[#1C1C22] border border-[#E50914]/35 rounded-xl p-12 text-center space-y-3 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <Loader2 className="w-8 h-8 text-[#E50914] animate-spin mx-auto" />
          <p className="text-sm font-medium text-[#FFFFFF]">
            {loadingMode === 'scan'
              ? 'Submitting URL to VirusTotal v3 and polling security engine analyses...'
              : 'Querying VirusTotal v3 for existing URL intelligence...'}
          </p>
          <p className="text-xs text-[#A1A1AA]">
            Live scans may take 5–20 seconds depending on VirusTotal queue depth.
          </p>
        </div>
      )}

      {/* Real VirusTotal Report */}
      {report && !isLoading && (
        <VtReportPanel
          report={report}
          geminiConfigured={integrationStatus.geminiConfigured}
          onRefreshPending={() => void handleRefreshPending()}
          isRefreshing={isRefreshing}
        />
      )}
    </div>
  );
}
