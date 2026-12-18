import { FormEvent, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Globe,
  Info,
  Loader2,
  RotateCcw,
  SearchCheck,
} from 'lucide-react';
import {
  ApiClientError,
  lookupDomainReputation,
} from '../services/virustotalApi';
import {
  ActivityTool,
  IntegrationStatus,
  RiskLevel,
  VirusTotalReport,
} from '../types/security';
import { VtReportPanel } from './VtReportPanel';

interface DomainCheckerViewProps {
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

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function DomainCheckerView({
  integrationStatus,
  onLogActivity,
}: DomainCheckerViewProps) {
  const [domainInput, setDomainInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [report, setReport] = useState<VirusTotalReport | null>(null);

  const validateDomain = (
    raw: string
  ): { domain: string | null; error: string | null } => {
    const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
    if (!trimmed) {
      return { domain: null, error: 'Please enter a domain name to inspect.' };
    }
    if (/\s/.test(trimmed)) {
      return { domain: null, error: 'Domain names cannot contain spaces.' };
    }
    if (trimmed.includes('://') || trimmed.includes('/')) {
      return {
        domain: null,
        error:
          'Enter only the domain name (e.g., example.com) without http:// or paths. Use Phishing URL Scanner for full URLs.',
      };
    }
    if (IPV4_REGEX.test(trimmed) || trimmed.includes(':')) {
      return {
        domain: null,
        error:
          'Enter a domain name (e.g., example.com), not an IP address. Use IP Reputation for IP addresses.',
      };
    }
    if (!DOMAIN_REGEX.test(trimmed)) {
      return {
        domain: null,
        error: 'Invalid domain format. Example: example.com',
      };
    }
    if (trimmed.endsWith('.local') || trimmed.endsWith('.internal')) {
      return {
        domain: null,
        error:
          'Local or internal domain names do not have public VirusTotal reputation records.',
      };
    }
    return { domain: trimmed, error: null };
  };

  const handleCheckDomain = async (e: FormEvent) => {
    e.preventDefault();
    const { domain, error: validationError } = validateDomain(domainInput);
    if (validationError || !domain) {
      setError(validationError);
      return;
    }

    setError(null);
    setInfoMessage(null);
    setReport(null);
    setIsLoading(true);

    try {
      const res = await lookupDomainReputation(domain);
      setReport(res);
      onLogActivity({
        tool: 'Domain Check',
        targetSummary: res.target,
        riskLevel: mapVtRiskToActivity(res.riskClassification),
        details: `VirusTotal domain reputation · ${res.stats.malicious} malicious, ${res.stats.suspicious} suspicious across ${res.stats.totalEngines} engines`,
        maliciousCount: res.stats.malicious,
        suspiciousCount: res.stats.suspicious,
        totalEngines: res.stats.totalEngines,
      });
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        setInfoMessage(
          'No existing VirusTotal reputation report was found for this domain.'
        );
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to check domain reputation with VirusTotal.'
        );
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleReset = () => {
    setDomainInput('');
    setReport(null);
    setError(null);
    setInfoMessage(null);
  };

  return (
    <div className="space-y-6 animate-view-enter">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            Domain Reputation Checker
          </h1>
          <p className="text-sm text-[#A1A1AA]">
            Query VirusTotal API v3 for domain community reputation, vendor categories, registrar metadata, and multi-engine detections.
          </p>
        </div>

        {report && (
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1C1C22] border border-[#2A2A32] text-xs font-medium text-[#FFFFFF] hover:border-[#E50914]/50 transition-colors self-start cursor-pointer whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5 text-[#FF3030]" />
            <span>Check Another Domain</span>
          </button>
        )}
      </div>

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
            Set <code className="font-mono text-[#FFFFFF]">VIRUSTOTAL_API_KEY</code> on the server (Settings &gt; Secrets) to enable live domain reputation lookups.
          </p>
        </div>
      )}

      <form
        onSubmit={handleCheckDomain}
        className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]"
      >
        <div className="space-y-2">
          <label
            htmlFor="domain-reputation-input"
            className="block text-xs font-medium text-[#A1A1AA]"
          >
            Domain Name
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Globe
                className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                id="domain-reputation-input"
                type="text"
                value={domainInput}
                onChange={(e) => {
                  setDomainInput(e.target.value);
                  if (error) setError(null);
                  if (infoMessage) setInfoMessage(null);
                }}
                placeholder="example.com"
                className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm font-mono text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
              />
            </div>

            <button
              type="submit"
              disabled={isLoading || !integrationStatus.virustotalConfigured}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.32)] disabled:opacity-50 transition-all whitespace-nowrap shrink-0 cursor-pointer"
            >
              {isLoading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Checking Domain...</span>
                </>
              ) : (
                <>
                  <SearchCheck className="w-4 h-4" />
                  <span>Check Domain Reputation</span>
                </>
              )}
            </button>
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

      {isLoading && (
        <div className="bg-[#1C1C22] border border-[#E50914]/35 rounded-xl p-12 text-center space-y-3 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <Loader2 className="w-8 h-8 text-[#E50914] animate-spin mx-auto" />
          <p className="text-sm font-medium text-[#FFFFFF]">
            Querying VirusTotal v3 for domain reputation and security vendor verdicts...
          </p>
        </div>
      )}

      {report && !isLoading && (
        <VtReportPanel
          report={report}
          geminiConfigured={integrationStatus.geminiConfigured}
        />
      )}
    </div>
  );
}
