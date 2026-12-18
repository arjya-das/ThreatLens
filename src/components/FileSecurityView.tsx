import { ChangeEvent, DragEvent, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  Copy,
  FileLock2,
  Info,
  Loader2,
  SearchCheck,
  ShieldAlert,
  Upload,
  UploadCloud,
} from 'lucide-react';
import { computeFileSha256, formatBytes } from '../services/fileHasher';
import {
  ApiClientError,
  checkAnalysisStatus,
  lookupFileHashReport,
  uploadFileToVirusTotal,
} from '../services/virustotalApi';
import {
  ActivityTool,
  FileHashResult,
  IntegrationStatus,
  RiskLevel,
  VirusTotalReport,
} from '../types/security';
import { VtReportPanel } from './VtReportPanel';

interface FileSecurityViewProps {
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

const VT_MAX_UPLOAD_BYTES = 32 * 1024 * 1024; // 32 MB standard limit

function mapVtRiskToActivity(
  risk: VirusTotalReport['riskClassification']
): RiskLevel | 'Safe' | 'Unknown' {
  if (risk === 'HIGH RISK') return 'High';
  if (risk === 'MEDIUM RISK') return 'Medium';
  if (risk === 'LOW RISK') return 'Safe';
  return 'Unknown';
}

export function FileSecurityView({
  integrationStatus,
  onLogActivity,
}: FileSecurityViewProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isHashing, setIsHashing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hashResult, setHashResult] = useState<FileHashResult | null>(null);
  const [copied, setCopied] = useState(false);

  // VirusTotal lookup & consented upload state
  const [vtLoading, setVtLoading] = useState(false);
  const [vtLoadingMode, setVtLoadingMode] = useState<'lookup' | 'upload' | null>(
    null
  );
  const [vtNotFound, setVtNotFound] = useState(false);
  const [userConsent, setUserConsent] = useState(false);
  const [vtReport, setVtReport] = useState<VirusTotalReport | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const processFile = async (file: File) => {
    setError(null);
    setCopied(false);
    setVtReport(null);
    setVtNotFound(false);
    setUserConsent(false);
    setSelectedFile(file);

    const maxLocalHashBytes = 250 * 1024 * 1024;
    if (file.size > maxLocalHashBytes) {
      setError('File exceeds the 250 MB browser memory limit for local hashing.');
      return;
    }

    setIsHashing(true);
    try {
      const computed = await computeFileSha256(file);
      setHashResult(computed);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to generate SHA-256 hash for this file.'
      );
    } finally {
      setIsHashing(false);
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void processFile(file);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void processFile(file);
  };

  const handleCopyHash = async () => {
    if (!hashResult) return;
    try {
      await navigator.clipboard.writeText(hashResult.sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setError('Clipboard permission denied by browser.');
    }
  };

  const logVtFileScan = (res: VirusTotalReport, modeLabel: string) => {
    onLogActivity({
      tool: 'File Scan',
      targetSummary: `${hashResult?.fileName || res.target} (${formatBytes(
        hashResult?.fileSize ?? 0
      )})`,
      riskLevel: mapVtRiskToActivity(res.riskClassification),
      details: `${modeLabel} · ${res.stats.malicious} malicious, ${res.stats.suspicious} suspicious across ${res.stats.totalEngines} engines`,
      maliciousCount: res.stats.malicious,
      suspiciousCount: res.stats.suspicious,
      totalEngines: res.stats.totalEngines,
    });
  };

  const handleLookupHash = async () => {
    if (!hashResult) return;
    setError(null);
    setVtNotFound(false);
    setVtReport(null);
    setVtLoading(true);
    setVtLoadingMode('lookup');

    try {
      const report = await lookupFileHashReport(hashResult.sha256);
      setVtReport(report);
      logVtFileScan(report, 'VirusTotal SHA-256 lookup');
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        setVtNotFound(true);
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to check VirusTotal hash report.'
        );
      }
    } finally {
      setVtLoading(false);
      setVtLoadingMode(null);
    }
  };

  const handleUploadFile = async () => {
    if (!selectedFile || !hashResult) return;
    if (selectedFile.size > VT_MAX_UPLOAD_BYTES) {
      setError(
        'This file exceeds VirusTotal’s 32 MB standard upload limit. Only SHA-256 hash lookup is supported for files above 32 MB.'
      );
      return;
    }
    if (selectedFile.size === 0) {
      setError('Empty (0-byte) files cannot be uploaded to VirusTotal.');
      return;
    }
    if (!userConsent) {
      setError('Please check the consent box before uploading the file.');
      return;
    }

    setError(null);
    setVtLoading(true);
    setVtLoadingMode('upload');

    try {
      const report = await uploadFileToVirusTotal(selectedFile, true);
      report.sha256 = report.sha256 || hashResult.sha256;
      setVtReport(report);
      setVtNotFound(false);
      if (report.status === 'completed') {
        logVtFileScan(report, 'VirusTotal file upload scan');
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to upload file to VirusTotal.'
      );
    } finally {
      setVtLoading(false);
      setVtLoadingMode(null);
    }
  };

  const handleRefreshPending = async () => {
    if (!vtReport?.analysisId) return;
    setIsRefreshing(true);
    setError(null);
    try {
      const updated = await checkAnalysisStatus(
        vtReport.analysisId,
        'file',
        hashResult?.fileName || vtReport.target
      );
      updated.sha256 = updated.sha256 || hashResult?.sha256 || null;
      setVtReport(updated);
      if (updated.status === 'completed') {
        logVtFileScan(updated, 'VirusTotal file scan completed');
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to refresh VirusTotal file analysis status.'
      );
    } finally {
      setIsRefreshing(false);
    }
  };

  const exceedsUploadLimit =
    selectedFile !== null && selectedFile.size > VT_MAX_UPLOAD_BYTES;

  return (
    <div className="space-y-6 animate-view-enter">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-[#FFFFFF]">
          File Security Scanner
        </h1>
        <p className="text-sm text-[#A1A1AA]">
          Compute a local SHA-256 hash in your browser, check VirusTotal for existing threat reports, or upload with explicit consent (max 32 MB).
        </p>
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
            Local SHA-256 hashing still works in your browser, but server-side VirusTotal hash lookup and file scanning require{' '}
            <code className="font-mono text-[#FFFFFF]">VIRUSTOTAL_API_KEY</code>.
          </p>
        </div>
      )}

      {/* Mandatory Disclaimer Banner */}
      <div className="flex items-start gap-3 p-4 rounded-xl bg-gradient-to-r from-[#1C1C22] to-[#231B12] border border-[#F59E0B]/40 text-xs text-[#A1A1AA]">
        <AlertTriangle className="w-4 h-4 text-[#F59E0B] shrink-0 mt-0.5" aria-hidden="true" />
        <p className="leading-relaxed">
          <span className="font-semibold text-[#F59E0B]">Important Security Notice:</span>{' '}
          Never assume a file is malware-free simply because its SHA-256 hash was generated or because zero VirusTotal engines flagged it. Files uploaded to VirusTotal may be shared with the security community—never upload confidential documents.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Upload Zone */}
        <div className="lg:col-span-6 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <input
            ref={inputRef}
            type="file"
            onChange={handleFileChange}
            className="hidden"
            aria-label="Choose a file to inspect"
          />

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={`rounded-xl border-2 border-dashed p-10 text-center transition-colors ${
              isDragging
                ? 'border-[#E50914] bg-[#E50914]/10'
                : 'border-[#2A2A32] bg-[#0D0D0F]/70 hover:border-[#E50914]/50'
            }`}
          >
            <div className="mx-auto w-12 h-12 rounded-xl bg-[#1C1C22] border border-[#E50914]/35 flex items-center justify-center text-[#FF3030] mb-4">
              {isHashing ? (
                <Loader2 className="w-6 h-6 animate-spin text-[#E50914]" />
              ) : (
                <UploadCloud className="w-6 h-6" />
              )}
            </div>
            <h2 className="text-base font-semibold text-[#FFFFFF]">
              {isHashing
                ? 'ThreatLens is computing SHA-256 digest...'
                : 'Drop a file here or browse'}
            </h2>
            <p className="text-xs text-[#A1A1AA] mt-1.5 max-w-xs mx-auto">
              SHA-256 is computed locally first—nothing is uploaded until you explicitly consent. VirusTotal uploads support up to 32 MB.
            </p>
            <button
              type="button"
              disabled={isHashing || vtLoading}
              onClick={() => inputRef.current?.click()}
              className="mt-5 inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.32)] disabled:opacity-60 transition-all cursor-pointer"
            >
              <FileLock2 className="w-4 h-4" />
              <span>Select File</span>
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 p-3 rounded-lg bg-[#E50914]/15 border border-[#E50914]/40 text-xs text-[#FF3030]"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#FF3030]" />
              <span>{error}</span>
            </div>
          )}
        </div>

        {/* Hash Details + VirusTotal Lookup / Consent Upload */}
        <div className="lg:col-span-6 space-y-6">
          <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
            <h2 className="text-base font-semibold text-[#FFFFFF]">
              File Fingerprint & VirusTotal Actions
            </h2>

            {!hashResult && !isHashing && (
              <p className="text-xs text-[#A1A1AA] py-6">
                Select any file on the left to inspect its metadata, compute its SHA-256 hash locally, and check VirusTotal.
              </p>
            )}

            {hashResult && !isHashing && (
              <div className="space-y-4">
                <dl className="divide-y divide-[#2A2A32] text-xs">
                  <div className="py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-[#A1A1AA]">File Name</dt>
                    <dd className="font-mono text-[#FFFFFF] truncate max-w-[260px]">
                      {hashResult.fileName}
                    </dd>
                  </div>
                  <div className="py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-[#A1A1AA]">File Size</dt>
                    <dd className="font-mono tabular-nums text-[#FFFFFF]">
                      {formatBytes(hashResult.fileSize)} ({hashResult.fileSize.toLocaleString()} bytes)
                    </dd>
                  </div>
                  <div className="py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-[#A1A1AA]">Declared Type</dt>
                    <dd className="font-mono text-[#A1A1AA] truncate max-w-[260px]">
                      {hashResult.fileType}
                    </dd>
                  </div>
                </dl>

                {hashResult.extensionRiskNote && (
                  <div className="flex items-start gap-2.5 p-3 rounded-lg bg-[#E50914]/15 border border-[#E50914]/40 text-xs text-[#FF3030]">
                    <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{hashResult.extensionRiskNote}</span>
                  </div>
                )}

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-[#A1A1AA]">
                      SHA-256 Cryptographic Hash
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyHash()}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#0D0D0F] border border-[#2A2A32] text-xs font-medium text-[#FFFFFF] hover:border-[#E50914]/50 transition-colors cursor-pointer"
                    >
                      {copied ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-[#22C55E]" />
                          <span className="text-[#22C55E]">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy Hash</span>
                        </>
                      )}
                    </button>
                  </div>
                  <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#E50914]/35 font-mono text-xs text-[#FFFFFF] break-all select-all">
                    {hashResult.sha256}
                  </div>
                </div>

                {/* Lookup Existing Report Button */}
                <div className="pt-2 border-t border-[#2A2A32] space-y-3">
                  <button
                    type="button"
                    onClick={() => void handleLookupHash()}
                    disabled={
                      vtLoading || !integrationStatus.virustotalConfigured
                    }
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#E50914]/50 text-xs font-semibold text-[#FFFFFF] hover:bg-[#E50914] disabled:opacity-50 transition-all cursor-pointer"
                  >
                    {vtLoadingMode === 'lookup' ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        <span>Checking VirusTotal Hash Database...</span>
                      </>
                    ) : (
                      <>
                        <SearchCheck className="w-4 h-4" />
                        <span>Check Existing VirusTotal Report (SHA-256)</span>
                      </>
                    )}
                  </button>

                  {/* If no existing report, show consented upload option */}
                  {vtNotFound && (
                    <div className="p-4 rounded-xl bg-[#0D0D0F] border border-[#F59E0B]/40 space-y-3">
                      <div className="flex items-start gap-2 text-xs text-[#F59E0B]">
                        <Info className="w-4 h-4 shrink-0 mt-0.5" />
                        <p className="leading-relaxed">
                          <strong>No existing report found</strong> for this SHA-256 hash on VirusTotal. You can optionally upload the file for live multi-engine scanning.
                        </p>
                      </div>

                      {exceedsUploadLimit ? (
                        <div className="text-xs text-[#FF3030]">
                          File size ({formatBytes(selectedFile!.size)}) exceeds the 32 MB VirusTotal upload limit.
                        </div>
                      ) : (
                        <>
                          <label className="flex items-start gap-2.5 text-xs text-[#A1A1AA] cursor-pointer">
                            <input
                              type="checkbox"
                              checked={userConsent}
                              onChange={(e) => setUserConsent(e.target.checked)}
                              className="mt-0.5 accent-[#E50914]"
                            />
                            <span className="leading-relaxed">
                              I understand that uploaded files may be shared with VirusTotal’s security community and confirm this file contains no confidential or sensitive data.
                            </span>
                          </label>

                          <button
                            type="button"
                            onClick={() => void handleUploadFile()}
                            disabled={
                              !userConsent ||
                              vtLoading ||
                              !integrationStatus.virustotalConfigured
                            }
                            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-xs font-semibold hover:bg-[#8B0000] shadow-[0_0_16px_rgba(229,9,20,0.3)] disabled:opacity-50 transition-all cursor-pointer"
                          >
                            {vtLoadingMode === 'upload' ? (
                              <>
                                <Loader2 className="w-4 h-4 animate-spin" />
                                <span>Uploading & Polling VirusTotal...</span>
                              </>
                            ) : (
                              <>
                                <Upload className="w-4 h-4" />
                                <span>Upload & Scan File on VirusTotal</span>
                              </>
                            )}
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* VirusTotal Loading Spinner */}
      {vtLoading && (
        <div className="bg-[#1C1C22] border border-[#E50914]/35 rounded-xl p-10 text-center space-y-3 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <Loader2 className="w-8 h-8 text-[#E50914] animate-spin mx-auto" />
          <p className="text-sm font-medium text-[#FFFFFF]">
            {vtLoadingMode === 'upload'
              ? 'Uploading file to VirusTotal v3 and waiting for engine results...'
              : 'Looking up SHA-256 report on VirusTotal v3...'}
          </p>
        </div>
      )}

      {/* Real VirusTotal File Report */}
      {vtReport && !vtLoading && (
        <VtReportPanel
          report={vtReport}
          geminiConfigured={integrationStatus.geminiConfigured}
          onRefreshPending={() => void handleRefreshPending()}
          isRefreshing={isRefreshing}
          extraNote="Note: Zero detections on VirusTotal never guarantees a file is completely malware-free."
        />
      )}
    </div>
  );
}
