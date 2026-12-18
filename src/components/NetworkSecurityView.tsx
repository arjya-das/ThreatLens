import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Circle,
  GlobeLock,
  Info,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { NETWORK_CHECKLIST_ITEMS } from '../services/storageService';
import { ActivityTool, RiskLevel } from '../types/security';

interface NetworkSecurityViewProps {
  completedChecklistIds: string[];
  onToggleChecklist: (id: string) => void;
  onLogActivity: (entry: {
    tool: ActivityTool;
    targetSummary: string;
    riskLevel: RiskLevel | 'Safe';
    details: string;
  }) => void;
}

interface NetworkInfoSnapshot {
  online: boolean;
  protocol: string;
  isHttps: boolean;
  isSecureContext: boolean;
  webCryptoReady: boolean;
  effectiveType: string;
  downlink: string;
  rtt: string;
  cookiesEnabled: boolean;
  language: string;
}

interface BrowserConnection {
  effectiveType?: string;
  downlink?: number;
  rtt?: number;
}

function readNetworkSnapshot(): NetworkInfoSnapshot {
  const nav = navigator as Navigator & { connection?: BrowserConnection };
  const conn = nav.connection;
  const protocol = window.location.protocol.replace(':', '').toUpperCase();
  const isHttps = window.location.protocol === 'https:';

  return {
    online: navigator.onLine,
    protocol,
    isHttps,
    isSecureContext: window.isSecureContext,
    webCryptoReady: Boolean(window.crypto && window.crypto.subtle),
    effectiveType: conn?.effectiveType
      ? conn.effectiveType.toUpperCase()
      : 'Not exposed by browser',
    downlink:
      typeof conn?.downlink === 'number'
        ? `${conn.downlink} Mbps (est.)`
        : 'Not exposed by browser',
    rtt:
      typeof conn?.rtt === 'number'
        ? `${conn.rtt} ms (est.)`
        : 'Not exposed by browser',
    cookiesEnabled: navigator.cookieEnabled,
    language: navigator.language || 'en-US',
  };
}

export function NetworkSecurityView({
  completedChecklistIds,
  onToggleChecklist,
  onLogActivity,
}: NetworkSecurityViewProps) {
  const [snapshot, setSnapshot] = useState<NetworkInfoSnapshot>(() =>
    readNetworkSnapshot()
  );
  const [loggedSuccess, setLoggedSuccess] = useState(false);

  useEffect(() => {
    const sync = () => setSnapshot(readNetworkSnapshot());
    window.addEventListener('online', sync);
    window.addEventListener('offline', sync);
    return () => {
      window.removeEventListener('online', sync);
      window.removeEventListener('offline', sync);
    };
  }, []);

  const handleRefresh = () => {
    const next = readNetworkSnapshot();
    setSnapshot(next);
    onLogActivity({
      tool: 'Network Check',
      targetSummary: `${next.protocol} · ${next.online ? 'Online' : 'Offline'}`,
      riskLevel: next.isSecureContext ? 'Safe' : 'Medium',
      details: `Secure context: ${next.isSecureContext ? 'Yes' : 'No'} · Web Crypto: ${
        next.webCryptoReady ? 'Available' : 'Unavailable'
      }`,
    });
    setLoggedSuccess(true);
    setTimeout(() => setLoggedSuccess(false), 2200);
  };

  const completedCount = completedChecklistIds.length;
  const totalCount = NETWORK_CHECKLIST_ITEMS.length;
  const checklistPct = Math.round((completedCount / totalCount) * 100);

  return (
    <div className="space-y-6 animate-view-enter">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            Network Security
          </h1>
          <p className="text-sm text-[#A1A1AA]">
            Review real-time browser connection diagnostics, HTTPS transport posture, and complete your network hardening checklist.
          </p>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_18px_rgba(229,9,20,0.3)] transition-all self-start cursor-pointer whitespace-nowrap shrink-0"
        >
          <RefreshCw className="w-4 h-4" />
          <span>{loggedSuccess ? 'Diagnostics Logged' : 'Refresh & Log Check'}</span>
        </button>
      </div>

      {/* Educational Scope Note */}
      <div className="flex items-start gap-3 p-4 rounded-xl bg-gradient-to-r from-[#1C1C22] to-[#231417] border border-[#E50914]/35 text-xs text-[#A1A1AA]">
        <Info className="w-4 h-4 text-[#FF3030] shrink-0 mt-0.5" aria-hidden="true" />
        <p className="leading-relaxed">
          <span className="font-semibold text-[#FFFFFF]">Browser Sandbox Transparency:</span>{' '}
          For user privacy, web browsers cannot directly read router Wi-Fi encryption modes, local firewall rules, or open LAN ports. Below are the genuine connection signals your browser exposes, paired with an interactive hardening checklist.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Live Browser Connection Diagnostics */}
        <div className="lg:col-span-5 space-y-6">
          <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-4 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-[#FFFFFF]">
                Browser Connection Status
              </h2>
              {snapshot.online ? (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#22C55E]">
                  <Wifi className="w-3.5 h-3.5" />
                  <span>Online</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#FF3030]">
                  <WifiOff className="w-3.5 h-3.5" />
                  <span>Offline</span>
                </span>
              )}
            </div>

            {/* HTTPS Highlight Card */}
            <div className="p-4 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] flex items-start gap-3">
              {snapshot.isHttps ? (
                <Lock className="w-5 h-5 text-[#22C55E] shrink-0 mt-0.5" />
              ) : (
                <Unlock className="w-5 h-5 text-[#F59E0B] shrink-0 mt-0.5" />
              )}
              <div>
                <div className="text-sm font-semibold text-[#FFFFFF]">
                  {snapshot.isHttps
                    ? 'HTTPS Encrypted Transport Active'
                    : `Running on ${snapshot.protocol} (${
                        snapshot.isSecureContext ? 'Local Secure Context' : 'Unencrypted'
                      })`}
                </div>
                <p className="text-xs text-[#A1A1AA] mt-1 leading-relaxed">
                  {snapshot.isHttps
                    ? 'Traffic between your browser and this host is encrypted with TLS.'
                    : snapshot.isSecureContext
                    ? 'Localhost contexts are treated as secure by browsers for development, though public sites should always enforce HTTPS.'
                    : 'Plain HTTP exposes traffic to interception on shared networks.'}
                </p>
              </div>
            </div>

            <dl className="divide-y divide-[#2A2A32] text-xs">
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-[#A1A1AA]">Secure Context</dt>
                <dd
                  className={`font-medium ${
                    snapshot.isSecureContext ? 'text-[#22C55E]' : 'text-[#F59E0B]'
                  }`}
                >
                  {snapshot.isSecureContext ? 'Verified' : 'Not Secure'}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-[#A1A1AA]">Web Crypto API</dt>
                <dd className="font-medium text-[#FFFFFF]">
                  {snapshot.webCryptoReady ? 'Available' : 'Unavailable'}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-[#A1A1AA]">Connection Profile</dt>
                <dd className="font-mono text-[#FFFFFF]">{snapshot.effectiveType}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-[#A1A1AA]">Estimated Downlink</dt>
                <dd className="font-mono tabular-nums text-[#FFFFFF]">{snapshot.downlink}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-[#A1A1AA]">Estimated Latency (RTT)</dt>
                <dd className="font-mono tabular-nums text-[#FFFFFF]">{snapshot.rtt}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-[#A1A1AA]">Browser Cookies</dt>
                <dd className="text-[#FFFFFF]">
                  {snapshot.cookiesEnabled ? 'Enabled' : 'Disabled'}
                </dd>
              </div>
            </dl>
          </div>

          {/* Practical Network Recommendations */}
          <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-3 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
            <div className="flex items-center gap-2">
              <GlobeLock className="w-4 h-4 text-[#FF3030]" />
              <h2 className="text-base font-semibold text-[#FFFFFF]">
                Key Network Recommendations
              </h2>
            </div>
            <ul className="space-y-2.5 text-xs text-[#A1A1AA] leading-relaxed">
              <li className="flex items-start gap-2">
                <ShieldCheck className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                <span>
                  Use a trusted VPN or mobile hotspot instead of open public Wi-Fi when accessing banking, email, or work accounts.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <ShieldCheck className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                <span>
                  Keep router firmware updated and separate smart-home IoT devices onto a guest Wi-Fi network.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <ShieldCheck className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                <span>
                  Never bypass browser TLS certificate warnings on unfamiliar networks—they often signal captive-portal interception or MITM tampering.
                </span>
              </li>
            </ul>
          </div>
        </div>

        {/* Interactive Network Safety Checklist */}
        <div className="lg:col-span-7 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-5 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-4 border-b border-[#2A2A32]">
            <div>
              <h2 className="text-lg font-semibold text-[#FFFFFF]">
                Network Safety Checklist
              </h2>
              <p className="text-xs text-[#A1A1AA] mt-0.5">
                Track completed hardening steps. Progress updates your Dashboard Security Score.
              </p>
            </div>
            <div className="text-right shrink-0">
              <div className="text-sm font-mono tabular-nums font-semibold text-[#FF3030]">
                {completedCount} / {totalCount} ({checklistPct}%)
              </div>
            </div>
          </div>

          <div className="h-2 w-full rounded-full bg-[#0D0D0F] overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#8B0000] via-[#E50914] to-[#FF3030] transition-all duration-300"
              style={{ width: `${checklistPct}%` }}
            />
          </div>

          <div className="space-y-2.5">
            {NETWORK_CHECKLIST_ITEMS.map((item) => {
              const checked = completedChecklistIds.includes(item.id);
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onToggleChecklist(item.id)}
                  aria-pressed={checked}
                  className={`w-full text-left flex items-start gap-3 p-4 rounded-xl border transition-all cursor-pointer ${
                    checked
                      ? 'bg-[#0D0D0F] border-[#E50914]/45 shadow-[0_0_14px_rgba(229,9,20,0.12)]'
                      : 'bg-[#0D0D0F]/60 border-[#2A2A32] hover:border-[#E50914]/45'
                  }`}
                >
                  {checked ? (
                    <CheckCircle2 className="w-5 h-5 text-[#22C55E] shrink-0 mt-0.5" />
                  ) : (
                    <Circle className="w-5 h-5 text-[#A1A1AA]/60 shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-1">
                    <div className="text-sm font-medium text-[#FFFFFF]">
                      {item.title}
                    </div>
                    <p className="text-xs text-[#A1A1AA] leading-relaxed">
                      {item.description}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
