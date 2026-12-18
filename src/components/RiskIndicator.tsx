import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
} from 'lucide-react';
import { RiskLevel } from '../types/security';

interface RiskIndicatorProps {
  level: RiskLevel | 'Safe' | 'Unknown';
  compact?: boolean;
}

export function RiskIndicator({ level, compact = false }: RiskIndicatorProps) {
  const config = {
    Safe: {
      icon: CheckCircle2,
      text: 'Safe',
      textColor: 'text-[#22C55E]',
      bgColor: 'bg-[#22C55E]/10 border-[#22C55E]/30',
    },
    Low: {
      icon: Info,
      text: 'Low Risk',
      textColor: 'text-zinc-200',
      bgColor: 'bg-[#2A2A32]/60 border-[#3B3B45]',
    },
    Medium: {
      icon: AlertTriangle,
      text: 'Medium Risk',
      textColor: 'text-[#F59E0B]',
      bgColor: 'bg-[#F59E0B]/10 border-[#F59E0B]/35',
    },
    High: {
      icon: AlertOctagon,
      text: 'High Risk',
      textColor: 'text-[#FF3030]',
      bgColor: 'bg-[#E50914]/15 border-[#E50914]/45',
    },
    Critical: {
      icon: AlertOctagon,
      text: 'Critical Risk',
      textColor: 'text-[#FF3030]',
      bgColor: 'bg-[#E50914]/25 border-[#FF3030]/60',
    },
    Unknown: {
      icon: HelpCircle,
      text: 'Unknown',
      textColor: 'text-[#A1A1AA]',
      bgColor: 'bg-[#2A2A32] border-[#3F3F4A]',
    },
  }[level];

  const Icon = config.icon;

  if (compact) {
    return (
      <span
        className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${config.textColor}`}
      >
        <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{config.text}</span>
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-xs font-medium whitespace-nowrap ${config.bgColor} ${config.textColor}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{config.text}</span>
    </span>
  );
}
