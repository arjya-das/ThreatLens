import { FormEvent, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Info,
  Loader2,
  Network,
  RotateCcw,
  SearchCheck,
} from 'lucide-react';
import {
  ApiClientError,
  lookupIpReputation,
} from '../services/virustotalApi';
import {
  ActivityTool,
  IntegrationStatus,
  RiskLevel,
  VirusTotalReport,
} from '../types/security';
import { VtReportPanel } from './VtReportPanel';

interface IpCheckerViewProps {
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

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255 && String(n) === part;
  });
}

function isValidIpv6(ip: string): boolean {
  if (!ip.includes(':')) return false;
  if (ip.split('::').length > 2) return false;
  return /^[0-9a-fA-F:]+$/.test(ip) && ip.length <= 45;
}

function isPrivateOrLocalIp(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (isValidIpv4(lower)) {
    const octets = lower.split('.').map(Number);
    if (octets[0] === 127 || octets[0] === 10 || octets[0] === 0) return true;
    if (octets[0] === 169 && octets[1] === 254) return true;
    if (octets[0] === 192 && octets[1] === 168) return true;
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
    return false;
  }
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd')
  );
}

export function IpCheckerView({
  integrationStatus,
  onLogActivity,
}: IpCheckerViewProps) {
  const [ipInput, setIpInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [report, setReport] = useState<VirusTotalReport | null>(null);

  const validateIp = (raw: string): { ip: string | null; error: string | null } => {
    const trimmed = raw.trim();
    if (!trimmed) {
      return { ip: null, error: 'Please enter an IPv4 or IPv6 address.' };
    }
    if (/\s/.test(trimmed)) {
      return { ip: null, error: 'IP addresses cannot contain spaces.' };
    }
    if (!isValidIpv4(trimmed) && !isValidIpv6(trimmed)) {
      return {
        ip: null,
        error: 'Invalid IPv4 or IPv6 address format. Example: 8.8.8.8',
      };
    }
    if (isPrivateOrLocalIp(trimmed)) {
      return {
        ip: null,
        error:
          'Private, loopback, or link-local IP addresses do not have public VirusTotal threat intelligence.',
      };
    }
    return { ip: trimmed, error: null };
  };

  const handleCheckIp = async (e: FormEvent) => {
    e.preventDefault();
    const { ip, error: validationError } = validateIp(ipInput);
    if (validationError || !ip) {
      setError(validationError);
      return;
    }

    setError(null);
    setInfoMessage(null);
    setReport(null);
    setIsLoading(true);

    try {
      const res = await lookupIpReputation(ip);
      setReport(res);
      onLogActivity({
        tool: 'IP Check',
        targetSummary: res.target,
        riskLevel: mapVtRiskToActivity(res.riskClassification),
        details: `VirusTotal IP intelligence · ${res.stats.malicious} malicious, ${res.stats.suspicious} suspicious across ${res.stats.totalEngines} engines`,
        maliciousCount: res.stats.malicious,
        suspiciousCount: res.stats.suspicious,
        totalEngines: res.stats.totalEngines,
      });
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        setInfoMessage(
          'No existing VirusTotal report was found for this IP address.'
        );
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to check IP reputation with VirusTotal.'
        );
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleReset = () => {
    setIpInput('');
    setReport(null);
    setError(null);
    setInfoMessage(null);
  };

  return (
    <div className="space-y-6 animate-view-enter">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            IP Address Reputation Checker
          </h1>
          <p className="text-sm text-[#A1A1AA]">
            Query VirusTotal API v3 for public IPv4/IPv6 geolocation, ASN/network ownership, reputation score, and engine detections.
          </p>
        </div>

        {report && (
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1C1C22] border border-[#2A2A32] text-xs font-medium text-[#FFFFFF] hover:border-[#E50914]/50 transition-colors self-start cursor-pointer whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5 text-[#FF3030]" />
            <span>Check Another IP</span>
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
            Set <code className="font-mono text-[#FFFFFF]">VIRUSTOTAL_API_KEY</code> on the server (Settings &gt; Secrets) to enable live IP address reputation lookups.
          </p>
        </div>
      )}

      <form
        onSubmit={handleCheckIp}
        className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]"
      >
        <div className="space-y-2">
          <label
            htmlFor="ip-reputation-input"
            className="block text-xs font-medium text-[#A1A1AA]"
          >
            Public IPv4 or IPv6 Address
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Network
                className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                id="ip-reputation-input"
                type="text"
                value={ipInput}
                onChange={(e) => {
                  setIpInput(e.target.value);
                  if (error) setError(null);
                  if (infoMessage) setInfoMessage(null);
                }}
                placeholder="8.8.8.8"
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
                  <span>Checking IP...</span>
                </>
              ) : (
                <>
                  <SearchCheck className="w-4 h-4" />
                  <span>Check IP Reputation</span>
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
            Querying VirusTotal v3 for IP intelligence, ASN data, and engine detections...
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
