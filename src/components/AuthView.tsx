import { FormEvent, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  LogOut,
  Mail,
  Shield,
  User,
  UserPlus,
} from 'lucide-react';
import { AuthSession } from '../types/security';

interface AuthViewProps {
  authSession: AuthSession | null;
  onSignIn: (session: AuthSession) => void;
  onSignOut: () => void;
  onBackToDashboard: () => void;
}

export function AuthView({
  authSession,
  onSignIn,
  onSignOut,
  onBackToDashboard,
}: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      setError('Please enter a valid email address.');
      return;
    }

    if (mode === 'register') {
      const cleanName = fullName.trim();
      if (cleanName.length < 2) {
        setError('Please enter your full name (at least 2 characters).');
        return;
      }
      if (password.length < 8) {
        setError('Password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }

      const session: AuthSession = {
        email: cleanEmail,
        displayName: cleanName,
        signedInAt: new Date().toISOString(),
        mode: 'local-session',
      };
      onSignIn(session);
      setSuccessMsg('Account created and signed in locally.');
      setPassword('');
      setConfirmPassword('');
      return;
    }

    if (password.length < 6) {
      setError('Please enter your password (minimum 6 characters).');
      return;
    }

    const derivedName =
      cleanEmail.split('@')[0].replace(/[._-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()) ||
      'Security Analyst';

    const session: AuthSession = {
      email: cleanEmail,
      displayName: derivedName,
      signedInAt: new Date().toISOString(),
      mode: 'local-session',
    };
    onSignIn(session);
    setSuccessMsg('Signed in to ThreatLens workspace.');
    setPassword('');
  };

  return (
    <div className="space-y-6 animate-view-enter max-w-2xl mx-auto py-2">
      <div className="flex items-center justify-between gap-4">
        <button
          type="button"
          onClick={onBackToDashboard}
          className="inline-flex items-center gap-2 text-xs font-medium text-[#A1A1AA] hover:text-[#FFFFFF] transition-colors cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Dashboard</span>
        </button>
      </div>

      <div className="bg-gradient-to-b from-[#1C1C22] to-[#171417] border border-[#E50914]/40 rounded-2xl p-6 sm:p-8 shadow-[0_14px_36px_rgba(0,0,0,0.5)] space-y-6">
        {/* ThreatLens Auth Header */}
        <div className="text-center space-y-2">
          <div className="mx-auto w-12 h-12 rounded-xl bg-gradient-to-br from-[#1C1C22] to-[#2B0F14] border border-[#E50914]/50 shadow-[0_0_20px_rgba(229,9,20,0.3)] flex items-center justify-center">
            <Shield className="w-6 h-6 text-[#FF3030]" />
          </div>
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            ThreatLens Account
          </h1>
          <p className="text-xs font-medium text-[#FF3030]">
            See the Threat. Stop the Risk.
          </p>
        </div>

        {authSession ? (
          <div className="space-y-5 pt-2">
            <div className="p-4 rounded-xl bg-[#0D0D0F] border border-[#22C55E]/35 space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#22C55E]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>Active Workspace Session</span>
              </div>
              <dl className="divide-y divide-[#2A2A32] text-xs">
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-[#A1A1AA]">Display Name</dt>
                  <dd className="text-[#FFFFFF] font-medium">
                    {authSession.displayName}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-[#A1A1AA]">Email</dt>
                  <dd className="text-[#FFFFFF] font-mono">
                    {authSession.email}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-[#A1A1AA]">Session Type</dt>
                  <dd className="text-[#A1A1AA]">
                    Local session (Firebase Auth ready)
                  </dd>
                </div>
              </dl>
            </div>

            {successMsg && (
              <div className="flex items-center gap-2 p-3 rounded-lg bg-[#22C55E]/10 border border-[#22C55E]/30 text-xs text-[#22C55E]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{successMsg}</span>
              </div>
            )}

            <div className="flex flex-col sm:flex-row gap-3">
              <button
                type="button"
                onClick={onBackToDashboard}
                className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.3)] transition-all cursor-pointer"
              >
                <span>Open Dashboard</span>
              </button>
              <button
                type="button"
                onClick={onSignOut}
                className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm font-medium text-[#A1A1AA] hover:text-[#FF3030] hover:border-[#E50914]/50 transition-colors cursor-pointer"
              >
                <LogOut className="w-4 h-4" />
                <span>Sign Out</span>
              </button>
            </div>
          </div>
        ) : (
          <>
            {/* Mode Switch Tabs */}
            <div
              role="tablist"
              aria-label="Authentication mode"
              className="grid grid-cols-2 p-1 rounded-lg bg-[#0D0D0F] border border-[#2A2A32]"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'login'}
                onClick={() => {
                  setMode('login');
                  setError(null);
                  setSuccessMsg(null);
                }}
                className={`py-2 rounded-md text-xs font-semibold transition-colors cursor-pointer ${
                  mode === 'login'
                    ? 'bg-[#E50914] text-[#FFFFFF] shadow-[0_0_14px_rgba(229,9,20,0.3)]'
                    : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'register'}
                onClick={() => {
                  setMode('register');
                  setError(null);
                  setSuccessMsg(null);
                }}
                className={`py-2 rounded-md text-xs font-semibold transition-colors cursor-pointer ${
                  mode === 'register'
                    ? 'bg-[#E50914] text-[#FFFFFF] shadow-[0_0_14px_rgba(229,9,20,0.3)]'
                    : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
                }`}
              >
                Create Account
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'register' && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="auth-full-name"
                    className="block text-xs font-medium text-[#A1A1AA]"
                  >
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      id="auth-full-name"
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Alex Mercer"
                      className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
                    />
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <label
                  htmlFor="auth-email"
                  className="block text-xs font-medium text-[#A1A1AA]"
                >
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@threatlens.sec"
                    className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="auth-password"
                  className="block text-xs font-medium text-[#A1A1AA]"
                >
                  Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      mode === 'register'
                        ? 'Minimum 8 characters'
                        : 'Enter your password'
                    }
                    className="w-full pl-10 pr-10 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 text-[#A1A1AA] hover:text-[#FFFFFF] cursor-pointer"
                  >
                    {showPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              {mode === 'register' && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="auth-confirm-password"
                    className="block text-xs font-medium text-[#A1A1AA]"
                  >
                    Confirm Password
                  </label>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-[#A1A1AA] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      id="auth-confirm-password"
                      type={showPassword ? 'text' : 'password'}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your password"
                      className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
                    />
                  </div>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="flex items-center gap-2 p-3 rounded-lg bg-[#E50914]/10 border border-[#E50914]/40 text-xs text-[#FF3030]"
                >
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_20px_rgba(229,9,20,0.35)] transition-all duration-150 cursor-pointer"
              >
                {mode === 'register' ? (
                  <>
                    <UserPlus className="w-4 h-4" />
                    <span>Create ThreatLens Account</span>
                  </>
                ) : (
                  <>
                    <Lock className="w-4 h-4" />
                    <span>Sign In to ThreatLens</span>
                  </>
                )}
              </button>

              <p className="text-[11px] text-center text-[#A1A1AA] leading-relaxed">
                Workspace authentication currently sets a local browser profile session and is structured for Firebase Authentication when connected.
              </p>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
