import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  analyzePasswordLocally,
  generateSecurePassword,
} from '../services/passwordAnalyzer';

export function PasswordSecurityView() {
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [copied, setCopied] = useState(false);

  const analysis = useMemo(
    () => analyzePasswordLocally(password),
    [password]
  );

  const strengthColor = useMemo(() => {
    if (password.length === 0) return 'bg-[#2A2A32]';
    if (analysis.score >= 65) return 'bg-[#22C55E]';
    if (analysis.score >= 45) return 'bg-[#F59E0B]';
    return 'bg-gradient-to-r from-[#8B0000] to-[#FF3030]';
  }, [analysis.score, password.length]);

  const strengthTextColor = useMemo(() => {
    if (password.length === 0) return 'text-[#A1A1AA]';
    if (analysis.score >= 65) return 'text-[#22C55E]';
    if (analysis.score >= 45) return 'text-[#F59E0B]';
    return 'text-[#FF3030]';
  }, [analysis.score, password.length]);

  const handleGenerate = () => {
    const generated = generateSecurePassword(16);
    setPassword(generated);
    setShowPassword(true);
    setCopied(false);
  };

  const handleCopy = async () => {
    if (!password) return;
    try {
      await navigator.clipboard.writeText(password);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const criteriaList = [
    { label: 'At least 8 characters', met: analysis.checks.minLength },
    { label: 'Recommended 14+ characters', met: analysis.checks.recommendedLength },
    { label: 'Lowercase letters (a-z)', met: analysis.checks.hasLowercase },
    { label: 'Uppercase letters (A-Z)', met: analysis.checks.hasUppercase },
    { label: 'Numbers (0-9)', met: analysis.checks.hasNumber },
    { label: 'Special symbols (!@#$...)', met: analysis.checks.hasSymbol },
    {
      label: 'No common words or keyboard sequences',
      met: analysis.checks.noCommonPattern,
    },
  ];

  return (
    <div className="space-y-6 animate-view-enter">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-[#FFFFFF]">
          Password Security
        </h1>
        <p className="text-sm text-[#A1A1AA]">
          Evaluate password entropy, character diversity, and predictable patterns locally in real time.
        </p>
      </div>

      {/* Zero-Storage Privacy Guarantee */}
      <div className="flex items-start gap-3 p-4 rounded-xl bg-gradient-to-r from-[#1C1C22] to-[#231417] border border-[#E50914]/35 text-xs text-[#A1A1AA]">
        <ShieldCheck className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" aria-hidden="true" />
        <p className="leading-relaxed">
          <span className="font-semibold text-[#FFFFFF]">Private Browser-Only Evaluation:</span>{' '}
          Passwords entered on ThreatLens stay strictly in local component memory. They are never saved to history, stored on disk, or transmitted over any network.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Input + Strength Meter */}
        <div className="lg:col-span-7 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-5 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <div className="space-y-2">
            <label
              htmlFor="password-analyzer-input"
              className="block text-xs font-medium text-[#A1A1AA]"
            >
              Test Password or Passphrase
            </label>
            <div className="relative">
              <KeyRound
                className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                id="password-analyzer-input"
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setCopied(false);
                }}
                autoComplete="off"
                spellCheck={false}
                placeholder="Type or generate a password to test..."
                className="w-full pl-10 pr-24 py-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm font-mono text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
              />
              <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="p-2 rounded-md text-[#A1A1AA] hover:text-[#FFFFFF] hover:bg-[#1C1C22] transition-colors cursor-pointer"
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
                {password && (
                  <button
                    type="button"
                    onClick={() => setPassword('')}
                    aria-label="Clear password input"
                    className="p-2 rounded-md text-[#A1A1AA] hover:text-[#FF3030] hover:bg-[#1C1C22] transition-colors cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <button
                type="button"
                onClick={handleGenerate}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#E50914] text-[#FFFFFF] text-xs font-semibold hover:bg-[#8B0000] shadow-[0_0_16px_rgba(229,9,20,0.28)] transition-all cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Generate 16-Char Random Password</span>
              </button>
              {password && (
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs font-medium text-[#FFFFFF] hover:border-[#E50914]/50 transition-colors cursor-pointer"
                >
                  {copied ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[#22C55E]" />
                      <span className="text-[#22C55E]">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              )}
            </div>
          </div>

          {/* Strength Meter */}
          <div className="space-y-2.5 pt-2 border-t border-[#2A2A32]">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-[#A1A1AA]">
                Password Strength
              </span>
              <span className={`text-sm font-semibold ${strengthTextColor}`}>
                {password.length === 0 ? 'Awaiting Input' : analysis.strengthLabel}
              </span>
            </div>

            <div className="h-2.5 w-full rounded-full bg-[#0D0D0F] overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-300 ${strengthColor}`}
                style={{
                  width: `${password.length === 0 ? 0 : Math.max(6, analysis.score)}%`,
                }}
              />
            </div>

            <div className="grid grid-cols-3 gap-3 pt-2">
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <div className="text-[11px] text-[#A1A1AA]">Length</div>
                <div className="text-base font-mono tabular-nums font-semibold text-[#FFFFFF] mt-0.5">
                  {analysis.length} chars
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <div className="text-[11px] text-[#A1A1AA]">Effective Entropy</div>
                <div className="text-base font-mono tabular-nums font-semibold text-[#FFFFFF] mt-0.5">
                  {analysis.entropyBits} bits
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]">
                <div className="text-[11px] text-[#A1A1AA]">Offline Crack Est.</div>
                <div className="text-xs font-semibold text-[#FFFFFF] mt-1">
                  {analysis.crackTimeEstimate}
                </div>
              </div>
            </div>
          </div>

          {/* Estimated Weaknesses */}
          <div className="space-y-2 pt-2 border-t border-[#2A2A32]">
            <h2 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
              Estimated Weaknesses
            </h2>
            {password.length === 0 ? (
              <p className="text-xs text-[#A1A1AA]">
                Enter a password above to detect common patterns, sequences, or insufficient length.
              </p>
            ) : analysis.weaknesses.length === 0 ? (
              <div className="flex items-center gap-2 text-xs text-[#22C55E]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>No structural weaknesses detected by local pattern checks.</span>
              </div>
            ) : (
              <ul className="space-y-2">
                {analysis.weaknesses.map((weakness, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2 text-xs text-[#F59E0B] leading-relaxed"
                  >
                    <AlertTriangle className="w-4 h-4 text-[#F59E0B] shrink-0 mt-0.5" />
                    <span>{weakness}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        {/* Right: Criteria & Recommendations */}
        <div className="lg:col-span-5 space-y-6">
          <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
            <h2 className="text-base font-semibold text-[#FFFFFF]">
              Structural Checks
            </h2>
            <ul className="space-y-2.5">
              {criteriaList.map((item) => (
                <li
                  key={item.label}
                  className="flex items-center justify-between text-xs py-1 border-b border-[#2A2A32]/70 last:border-none"
                >
                  <span className="text-[#FFFFFF]/90">{item.label}</span>
                  {password.length === 0 ? (
                    <span className="text-[#A1A1AA]/50">—</span>
                  ) : item.met ? (
                    <span className="inline-flex items-center gap-1 text-[#22C55E] font-medium">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Pass</span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[#FF3030]">
                      <XCircle className="w-3.5 h-3.5" />
                      <span>Missing</span>
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </div>

          <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-3 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
            <h2 className="text-base font-semibold text-[#FFFFFF]">
              Security Recommendations
            </h2>
            {analysis.recommendations.length === 0 ? (
              <p className="text-xs text-[#A1A1AA] leading-relaxed">
                Use unique 14+ character passwords or random 4-word passphrases for every account, and protect critical logins with MFA.
              </p>
            ) : (
              <ul className="space-y-2.5">
                {analysis.recommendations.map((rec, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2 text-xs text-[#FFFFFF]/90 leading-relaxed"
                  >
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
