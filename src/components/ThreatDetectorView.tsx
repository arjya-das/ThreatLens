import { FormEvent, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  Loader2,
  MessageSquareWarning,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import { analyzeSuspiciousMessage } from '../services/threatAnalyzer';
import { analyzeMessageWithServerAi } from '../services/virustotalApi';
import {
  ActivityTool,
  IntegrationStatus,
  MessageChannel,
  RiskLevel,
  ThreatAnalysisResult,
} from '../types/security';
import { RiskIndicator } from './RiskIndicator';
import { VtReportPanel } from './VtReportPanel';

interface ThreatDetectorViewProps {
  integrationStatus: IntegrationStatus;
  onLogActivity: (entry: {
    tool: ActivityTool;
    targetSummary: string;
    riskLevel: RiskLevel | 'Safe' | 'Unknown';
    details: string;
  }) => void;
}

const CHANNELS: { id: MessageChannel; label: string }[] = [
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'whatsapp', label: 'WhatsApp' },
  { id: 'social', label: 'Social Media' },
];

export function ThreatDetectorView({
  integrationStatus,
  onLogActivity,
}: ThreatDetectorViewProps) {
  const [channel, setChannel] = useState<MessageChannel>('sms');
  const [messageText, setMessageText] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [result, setResult] = useState<ThreatAnalysisResult | null>(null);

  const handleAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmed = messageText.trim();
    if (!trimmed) {
      setError('Please paste a suspicious message to inspect.');
      return;
    }
    if (trimmed.length < 10) {
      setError('Please enter at least 10 characters so patterns can be evaluated.');
      return;
    }

    setIsAnalyzing(true);
    try {
      const analysis = integrationStatus.geminiConfigured
        ? await analyzeMessageWithServerAi(trimmed, channel)
        : await analyzeSuspiciousMessage(trimmed, channel);

      setResult(analysis);
      onLogActivity({
        tool: 'Threat Detector',
        targetSummary: `${channel.toUpperCase()}: "${trimmed.slice(0, 48)}${
          trimmed.length > 48 ? '...' : ''
        }"`,
        riskLevel: analysis.riskLevel === 'Low' ? 'Safe' : analysis.riskLevel,
        details: `${analysis.indicators.length} indicator(s) via ${
          analysis.analysisMode === 'gemini-api'
            ? 'Gemini AI + VirusTotal URL check'
            : 'local pattern check'
        }.`,
      });
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to complete message inspection. Please try again.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleReset = () => {
    setMessageText('');
    setError(null);
    setResult(null);
  };

  return (
    <div className="space-y-6 animate-view-enter">
      {/* Header */}
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-[#FFFFFF]">
          AI Threat Detector
        </h1>
        <p className="text-sm text-[#A1A1AA]">
          Paste suspicious SMS, emails, WhatsApp, or social media messages for Gemini AI analysis and automatic VirusTotal lookup of embedded links.
        </p>
      </div>

      {/* Mode Notice */}
      <div className="flex items-start gap-3 p-4 rounded-xl bg-gradient-to-r from-[#1C1C22] to-[#231417] border border-[#E50914]/35 text-xs text-[#A1A1AA]">
        <Info className="w-4 h-4 text-[#FF3030] shrink-0 mt-0.5" aria-hidden="true" />
        <p className="leading-relaxed">
          {integrationStatus.geminiConfigured ? (
            <>
              <span className="font-semibold text-[#FFFFFF]">
                Gemini AI + VirusTotal Integration Active:
              </span>{' '}
              Messages are inspected by server-side Gemini AI, and any embedded public URLs are checked against existing VirusTotal threat intelligence.
            </>
          ) : (
            <>
              <span className="font-semibold text-[#FFFFFF]">
                Local Pattern Fallback (Gemini API Key Not Configured):
              </span>{' '}
              Configure <code className="font-mono text-[#FFFFFF]">GEMINI_API_KEY</code> on the server to enable AI-powered message inspection.
            </>
          )}
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Input Form */}
        <form
          onSubmit={handleAnalyze}
          className="lg:col-span-6 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-5 shadow-[0_10px_28px_rgba(0,0,0,0.35)]"
        >
          {/* Channel Selector */}
          <div className="space-y-2">
            <label className="block text-xs font-medium text-[#A1A1AA]">
              Message Channel
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {CHANNELS.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setChannel(c.id)}
                  className={`px-3 py-2 rounded-lg text-xs font-medium border transition-all cursor-pointer whitespace-nowrap ${
                    channel === c.id
                      ? 'bg-[#E50914]/15 border-[#E50914] text-[#FFFFFF] shadow-[0_0_14px_rgba(229,9,20,0.25)]'
                      : 'bg-[#0D0D0F] border-[#2A2A32] text-[#A1A1AA] hover:text-[#FFFFFF] hover:border-[#E50914]/40'
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>
          </div>

          {/* Message Textarea */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label
                htmlFor="suspicious-message-input"
                className="text-xs font-medium text-[#A1A1AA]"
              >
                Suspicious Message Content
              </label>
              <span className="text-xs text-[#A1A1AA] font-mono tabular-nums">
                {messageText.length} chars
              </span>
            </div>
            <textarea
              id="suspicious-message-input"
              rows={8}
              value={messageText}
              onChange={(e) => {
                setMessageText(e.target.value);
                if (error) setError(null);
              }}
              placeholder={`Paste the suspicious ${channel.toUpperCase()} message text here...`}
              className="w-full rounded-lg bg-[#0D0D0F] border border-[#2A2A32] p-3.5 text-sm text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914] resize-y"
            />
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

          <div className="flex items-center gap-3">
            <button
              type="submit"
              disabled={isAnalyzing}
              className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.32)] disabled:opacity-60 transition-all cursor-pointer"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Inspecting Message...</span>
                </>
              ) : (
                <>
                  <ShieldAlert className="w-4 h-4" />
                  <span>Analyze Message</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleReset}
              disabled={isAnalyzing}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm font-medium text-[#A1A1AA] hover:text-[#FFFFFF] hover:border-[#E50914]/40 transition-colors cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Reset</span>
            </button>
          </div>
        </form>

        {/* Results Panel */}
        <div className="lg:col-span-6 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          {!result && !isAnalyzing && (
            <div className="py-16 text-center space-y-3">
              <div className="mx-auto w-12 h-12 rounded-xl bg-[#0D0D0F] border border-[#E50914]/35 flex items-center justify-center text-[#FF3030]">
                <MessageSquareWarning className="w-6 h-6" />
              </div>
              <h2 className="text-base font-semibold text-[#FFFFFF]">
                Ready for Message Inspection
              </h2>
              <p className="text-xs text-[#A1A1AA] max-w-sm mx-auto leading-relaxed">
                Select a channel, paste a message on the left, and click Analyze Message to review risk indicators, embedded URL intelligence, and safety actions.
              </p>
            </div>
          )}

          {isAnalyzing && (
            <div className="py-16 text-center space-y-3">
              <Loader2 className="w-8 h-8 text-[#E50914] animate-spin mx-auto" />
              <p className="text-sm font-medium text-[#FFFFFF]">
                ThreatLens is analyzing message intent and embedded links...
              </p>
              <p className="text-xs text-[#A1A1AA]">
                Evaluating social engineering patterns and checking VirusTotal URL reports
              </p>
            </div>
          )}

          {result && !isAnalyzing && (
            <div className="space-y-5">
              {/* Risk Header */}
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#2A2A32]">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-xs text-[#A1A1AA]">
                    <span>Channel: {result.channel.toUpperCase()}</span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {result.analysisMode === 'gemini-api'
                        ? 'Gemini AI Analysis'
                        : 'Local Pattern Check'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      Score: {result.riskScore}/100
                    </span>
                  </div>
                  <h2 className="text-lg font-semibold text-[#FFFFFF]">
                    Inspection Assessment
                  </h2>
                </div>
                <RiskIndicator level={result.riskLevel} />
              </div>

              {/* Explanation */}
              <div className="space-y-1.5">
                <h3 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
                  Explanation
                </h3>
                <p className="text-sm text-[#FFFFFF]/90 leading-relaxed">
                  {result.explanation}
                </p>
              </div>

              {/* Suspicious Phrases */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
                  Suspicious Phrases Detected
                </h3>
                {result.suspiciousPhrases.length === 0 ? (
                  <p className="text-xs text-[#A1A1AA]">
                    No high-risk trigger phrases matched.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {result.suspiciousPhrases.map((phrase) => (
                      <code
                        key={phrase}
                        className="px-2.5 py-1 rounded-md bg-[#E50914]/15 border border-[#E50914]/40 text-xs text-[#FF3030] font-mono"
                      >
                        {phrase}
                      </code>
                    ))}
                  </div>
                )}
              </div>

              {/* Scam Indicators */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
                  Possible Scam Indicators
                </h3>
                <div className="space-y-2">
                  {result.indicators.map((ind, idx) => (
                    <div
                      key={`${ind.label}-${idx}`}
                      className="flex items-start gap-2.5 p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]"
                    >
                      {ind.severity === 'danger' ? (
                        <AlertCircle className="w-4 h-4 text-[#FF3030] shrink-0 mt-0.5" />
                      ) : ind.severity === 'warning' ? (
                        <AlertTriangle className="w-4 h-4 text-[#F59E0B] shrink-0 mt-0.5" />
                      ) : (
                        <Info className="w-4 h-4 text-[#A1A1AA] shrink-0 mt-0.5" />
                      )}
                      <div>
                        <div className="text-xs font-semibold text-[#FFFFFF]">
                          {ind.label}
                        </div>
                        <div className="text-xs text-[#A1A1AA] mt-0.5 leading-relaxed">
                          {ind.detail}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Recommended Actions */}
              <div className="space-y-2 pt-2 border-t border-[#2A2A32]">
                <h3 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
                  Recommended Safety Actions
                </h3>
                <ul className="space-y-2">
                  {result.recommendedActions.map((action, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2 text-xs text-[#FFFFFF]/90 leading-relaxed"
                    >
                      <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                      <span>{action}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Embedded URL VirusTotal Reports if found */}
      {result?.vtUrlReports && result.vtUrlReports.length > 0 && (
        <div className="space-y-4 pt-2">
          <h2 className="text-lg font-semibold text-[#FFFFFF]">
            VirusTotal Intelligence for Embedded Link(s)
          </h2>
          {result.vtUrlReports.map((vtRep) => (
            <VtReportPanel
              key={vtRep.target}
              report={vtRep}
              geminiConfigured={integrationStatus.geminiConfigured}
            />
          ))}
        </div>
      )}
    </div>
  );
}
