import {
  BotMessageSquare,
  ChevronLeft,
  ChevronRight,
  FileLock2,
  Globe,
  GraduationCap,
  KeyRound,
  LayoutDashboard,
  Link2,
  LogIn,
  Network,
  Settings,
  ShieldAlert,
  UserCheck,
  Wifi,
  X,
} from 'lucide-react';
import { AuthSession, NavPage } from '../types/security';

interface SidebarProps {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  authSession: AuthSession | null;
}

export const NAV_ITEMS: {
  id: NavPage;
  label: string;
  icon: typeof LayoutDashboard;
}[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'threat-detector', label: 'AI Threat Detector', icon: ShieldAlert },
  { id: 'url-scanner', label: 'Phishing URL Scanner', icon: Link2 },
  { id: 'domain-checker', label: 'Domain Reputation', icon: Globe },
  { id: 'ip-checker', label: 'IP Reputation', icon: Network },
  { id: 'password-security', label: 'Password Security', icon: KeyRound },
  { id: 'file-security', label: 'File Security', icon: FileLock2 },
  { id: 'network-security', label: 'Network Security', icon: Wifi },
  { id: 'ai-assistant', label: 'AI Security Assistant', icon: BotMessageSquare },
  { id: 'learning', label: 'Learning Center', icon: GraduationCap },
  { id: 'settings', label: 'Settings', icon: Settings },
];

function ThreatLensLogoMark() {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      className="w-5 h-5"
      aria-hidden="true"
    >
      <path
        d="M16 3L5.5 7.5V15.2C5.5 21.8 10 27.6 16 29.5C22 27.6 26.5 21.8 26.5 15.2V7.5L16 3Z"
        stroke="#FF3030"
        strokeWidth="2"
        strokeLinejoin="round"
        fill="rgba(229, 9, 20, 0.16)"
      />
      <circle cx="16" cy="15.5" r="4.2" stroke="#FFFFFF" strokeWidth="1.8" />
      <circle cx="16" cy="15.5" r="1.5" fill="#E50914" />
    </svg>
  );
}

export function Sidebar({
  activePage,
  onNavigate,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  authSession,
}: SidebarProps) {
  const handleSelect = (page: NavPage) => {
    onNavigate(page);
    onCloseMobile();
  };

  return (
    <>
      {/* Mobile backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-xs lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}

      <aside
        aria-label="Primary Sidebar Navigation"
        className={`fixed inset-y-0 left-0 z-50 flex flex-col bg-[#151518] border-r border-[#2A2A32] transition-all duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        } ${collapsed ? 'lg:w-[76px]' : 'lg:w-64'} w-64`}
      >
        {/* Brand Header */}
        <div
          className={`flex items-center h-16 px-4 border-b border-[#2A2A32] shrink-0 ${
            collapsed ? 'lg:justify-center' : 'justify-between'
          }`}
        >
          <button
            type="button"
            onClick={() => handleSelect('dashboard')}
            className="flex items-center gap-3 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E50914] rounded-lg group cursor-pointer"
            title="ThreatLens – See the Threat. Stop the Risk."
          >
            <span className="flex items-center justify-center w-9 h-9 rounded-lg bg-gradient-to-br from-[#1C1C22] to-[#2B0F14] border border-[#E50914]/50 shadow-[0_0_16px_rgba(229,9,20,0.28)] shrink-0 transition-transform duration-150 group-hover:scale-105">
              <ThreatLensLogoMark />
            </span>
            {!collapsed && (
              <span className="min-w-0">
                <span className="block font-display text-base font-bold tracking-tight text-[#FFFFFF] whitespace-nowrap leading-tight">
                  ThreatLens
                </span>
                <span className="block text-[10px] text-[#A1A1AA] truncate whitespace-nowrap">
                  See the Threat. Stop the Risk.
                </span>
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={onCloseMobile}
            className="p-2 rounded-lg text-[#A1A1AA] hover:text-[#FFFFFF] hover:bg-[#1C1C22] lg:hidden min-h-[40px] min-w-[40px] flex items-center justify-center cursor-pointer"
            aria-label="Close navigation menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                title={collapsed ? item.label : undefined}
                aria-current={isActive ? 'page' : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E50914] ${
                  collapsed ? 'lg:justify-center lg:px-0' : ''
                } ${
                  isActive
                    ? 'bg-gradient-to-r from-[#E50914]/20 via-[#E50914]/10 to-transparent text-[#FFFFFF] border border-[#E50914]/50 shadow-[0_0_18px_rgba(229,9,20,0.22)]'
                    : 'text-[#A1A1AA] border border-transparent hover:bg-[#1C1C22] hover:text-[#FFFFFF] hover:border-[#2A2A32] hover:translate-x-0.5'
                }`}
              >
                <Icon
                  className={`w-[18px] h-[18px] shrink-0 transition-colors ${
                    isActive ? 'text-[#FF3030]' : 'text-[#A1A1AA]'
                  }`}
                  aria-hidden="true"
                />
                <span
                  className={`truncate whitespace-nowrap ${
                    collapsed ? 'lg:hidden' : ''
                  }`}
                >
                  {item.label}
                </span>
              </button>
            );
          })}
        </nav>

        {/* Account & Collapse Footer */}
        <div className="p-3 border-t border-[#2A2A32] space-y-1.5">
          <button
            type="button"
            onClick={() => handleSelect('auth')}
            title={
              collapsed
                ? authSession
                  ? `Account: ${authSession.displayName}`
                  : 'Sign In / Register'
                : undefined
            }
            aria-current={activePage === 'auth' ? 'page' : undefined}
            className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-all duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E50914] ${
              collapsed ? 'lg:justify-center lg:px-0' : ''
            } ${
              activePage === 'auth'
                ? 'bg-gradient-to-r from-[#E50914]/20 to-transparent text-[#FFFFFF] border border-[#E50914]/50 shadow-[0_0_16px_rgba(229,9,20,0.2)]'
                : 'text-[#A1A1AA] border border-transparent hover:bg-[#1C1C22] hover:text-[#FFFFFF]'
            }`}
          >
            {authSession ? (
              <UserCheck className="w-4 h-4 shrink-0 text-[#22C55E]" />
            ) : (
              <LogIn className="w-4 h-4 shrink-0 text-[#FF3030]" />
            )}
            <span
              className={`truncate whitespace-nowrap ${
                collapsed ? 'lg:hidden' : ''
              }`}
            >
              {authSession ? authSession.displayName : 'Sign In / Register'}
            </span>
          </button>

          <button
            type="button"
            onClick={onToggleCollapse}
            className={`hidden lg:flex w-full items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-[#A1A1AA] hover:text-[#FFFFFF] hover:bg-[#1C1C22] transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E50914] ${
              collapsed ? 'justify-center px-0' : 'justify-between'
            }`}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {!collapsed && (
              <span className="whitespace-nowrap">Collapse Sidebar</span>
            )}
            {collapsed ? (
              <ChevronRight className="w-4 h-4 shrink-0" />
            ) : (
              <ChevronLeft className="w-4 h-4 shrink-0" />
            )}
          </button>
        </div>
      </aside>
    </>
  );
}
