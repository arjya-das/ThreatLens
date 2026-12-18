export type NavPage =
  | 'dashboard'
  | 'threat-detector'
  | 'url-scanner'
  | 'domain-checker'
  | 'ip-checker'
  | 'password-security'
  | 'file-security'
  | 'network-security'
  | 'ai-assistant'
  | 'learning'
  | 'settings'
  | 'auth';

export type MessageChannel = 'sms' | 'email' | 'whatsapp' | 'social';

export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type VtRiskClassification =
  | 'HIGH RISK'
  | 'MEDIUM RISK'
  | 'LOW RISK'
  | 'UNKNOWN';

export interface VtEngineResult {
  engine: string;
  category: string;
  result: string;
  method: string;
}

export interface VtStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
  totalEngines: number;
}

export interface VirusTotalReport {
  hasReport: boolean;
  targetType: 'url' | 'file' | 'domain' | 'ip';
  target: string;
  analysisId?: string;
  status: string;
  stats: VtStats;
  riskClassification: VtRiskClassification;
  lastAnalysisDate: string | null;
  reputation: number | null;
  categories: string[];
  country: string | null;
  network: string | null;
  asn: number | null;
  asOwner: string | null;
  fileType: string | null;
  fileName: string | null;
  sha256: string | null;
  engineResults: VtEngineResult[];
  technicalDetails: Record<string, unknown>;
}

export interface IntegrationStatus {
  virustotalConfigured: boolean;
  geminiConfigured: boolean;
  maxFileUploadBytes: number;
  pollTimeoutMs: number;
}

export interface ThreatAnalysisResult {
  riskLevel: RiskLevel;
  riskScore: number;
  channel: MessageChannel;
  analysisMode: 'local-heuristic' | 'gemini-api';
  suspiciousPhrases: string[];
  indicators: {
    label: string;
    detail: string;
    severity: 'info' | 'warning' | 'danger';
  }[];
  explanation: string;
  recommendedActions: string[];
  vtUrlReports?: VirusTotalReport[];
  checkedAt: string;
}

export interface UrlScanResult {
  originalInput: string;
  normalizedUrl: string;
  hostname: string;
  protocol: string;
  port: string;
  pathname: string;
  tld: string;
  riskLevel: RiskLevel;
  riskScore: number;
  httpsAvailable: boolean;
  impersonationTargets: string[];
  patternFindings: {
    label: string;
    detail: string;
    severity: 'safe' | 'warning' | 'danger';
  }[];
  reputationStatus: string;
  explanation: string;
  recommendedActions: string[];
  scannedAt: string;
}

export type PasswordStrengthLabel =
  | 'Very Weak'
  | 'Weak'
  | 'Fair'
  | 'Strong'
  | 'Very Strong';

export interface PasswordAnalysis {
  score: number;
  strengthLabel: PasswordStrengthLabel;
  entropyBits: number;
  crackTimeEstimate: string;
  poolSize: number;
  length: number;
  checks: {
    minLength: boolean;
    recommendedLength: boolean;
    hasLowercase: boolean;
    hasUppercase: boolean;
    hasNumber: boolean;
    hasSymbol: boolean;
    noCommonPattern: boolean;
  };
  weaknesses: string[];
  recommendations: string[];
}

export interface FileHashResult {
  fileName: string;
  fileSize: number;
  fileType: string;
  sha256: string;
  extensionRiskNote: string | null;
  isDoubleExtension: boolean;
  computedAt: string;
}

export type ActivityTool =
  | 'Threat Detector'
  | 'URL Scanner'
  | 'Domain Check'
  | 'IP Check'
  | 'Password Audit'
  | 'File Hash'
  | 'File Scan'
  | 'Network Check';

export interface ActivityLogEntry {
  id: string;
  tool: ActivityTool;
  targetSummary: string;
  riskLevel: RiskLevel | 'Safe' | 'Unknown';
  timestamp: string;
  details: string;
  maliciousCount?: number;
  suspiciousCount?: number;
  totalEngines?: number;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  mode?: 'local-knowledge' | 'gemini-api';
}

export interface LearningModule {
  id: string;
  title: string;
  category:
    | 'Phishing Awareness'
    | 'Password Safety'
    | 'Social Engineering'
    | 'Malware Awareness'
    | 'Safe Browsing';
  estimatedMinutes: number;
  summary: string;
  keySigns: string[];
  defenseSteps: string[];
  exampleScenario: {
    scenario: string;
    verdict: string;
  };
}

export interface QuizQuestion {
  id: string;
  category: LearningModule['category'];
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface UserSettings {
  displayName: string;
  logScanHistory: boolean;
  geminiEndpointUrl: string;
  threatIntelEnabled: boolean;
  firebaseSyncEnabled: boolean;
}

export interface SecurityScoreBreakdown {
  total: number;
  connectionScore: number;
  checklistScore: number;
  learningScore: number;
  hygieneScore: number;
}

export interface AuthSession {
  email: string;
  displayName: string;
  signedInAt: string;
  mode: 'local-session' | 'firebase-auth';
}
