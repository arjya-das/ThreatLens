import {
  ActivityLogEntry,
  AuthSession,
  LearningModule,
  QuizQuestion,
  SecurityScoreBreakdown,
  UserSettings,
} from '../types/security';

const STORAGE_KEYS = {
  SETTINGS: 'threatlens_settings_v1',
  ACTIVITIES: 'threatlens_activities_v1',
  CHECKLIST: 'threatlens_network_checklist_v1',
  MODULES: 'threatlens_completed_modules_v1',
  QUIZ_BEST: 'threatlens_quiz_best_v1',
  AUTH_SESSION: 'threatlens_auth_session_v1',
};

export const DEFAULT_SETTINGS: UserSettings = {
  displayName: 'Alex Mercer',
  logScanHistory: true,
  geminiEndpointUrl: '',
  threatIntelEnabled: false,
  firebaseSyncEnabled: false,
};

export const NETWORK_CHECKLIST_ITEMS = [
  {
    id: 'https-only',
    title: 'Enable HTTPS-Only Mode in Browser',
    description:
      'Force browsers to upgrade connections to encrypted HTTPS and warn before loading plain HTTP pages.',
  },
  {
    id: 'wpa3-router',
    title: 'Use WPA3 or WPA2-AES Wi-Fi Encryption',
    description:
      'Ensure your home wireless router uses modern encryption and a strong unique Wi-Fi passphrase.',
  },
  {
    id: 'router-admin',
    title: 'Change Default Router Admin Credentials',
    description:
      'Replace factory default admin usernames/passwords and disable remote WAN router management.',
  },
  {
    id: 'dns-doh',
    title: 'Enable Encrypted DNS (DNS-over-HTTPS)',
    description:
      'Prevent local network observers or ISPs from reading or tampering with DNS domain lookups.',
  },
  {
    id: 'public-wifi-vpn',
    title: 'Disable Auto-Join on Public Wi-Fi Networks',
    description:
      'Prevent devices from silently reconnecting to spoofed hotspots in cafes, hotels, or airports.',
  },
  {
    id: 'os-firewall',
    title: 'Verify OS Firewall & Automatic Updates',
    description:
      'Keep your operating system firewall active and security patches enabled to close network-exposed flaws.',
  },
];

export const LEARNING_MODULES: LearningModule[] = [
  {
    id: 'mod-phishing',
    title: 'Spotting Modern Phishing & Smishing',
    category: 'Phishing Awareness',
    estimatedMinutes: 4,
    summary:
      'Learn how attackers craft urgent SMS, email, and chat lures to harvest passwords and one-time passcodes.',
    keySigns: [
      'Mismatched sender domains or subtle lookalike spellings (e.g., paypa1-support.com).',
      'Artificial urgency claiming your account will be locked or penalized within hours.',
      'Links using URL shorteners or raw IP addresses instead of official company domains.',
    ],
    defenseSteps: [
      'Open a fresh browser tab and navigate directly to the official site instead of clicking links.',
      'Verify unusual requests by calling the organization using a trusted public number.',
      'Use phishing-resistant MFA (passkeys or security keys) wherever offered.',
    ],
    exampleScenario: {
      scenario:
        'SMS: "USPS: Your package has an unpaid $1.99 customs fee. Pay within 12 hours at http://usps-parcel-track.xyz to avoid return."',
      verdict:
        'High-Risk Smishing — combines delivery urgency, an unofficial .xyz domain, and a small payment lure to harvest card details.',
    },
  },
  {
    id: 'mod-passwords',
    title: 'Passphrases, Entropy & MFA Hygiene',
    category: 'Password Safety',
    estimatedMinutes: 5,
    summary:
      'Understand why length and uniqueness beat complex short passwords, and how MFA stops credential stuffing.',
    keySigns: [
      'Reusing the same password across email, banking, and retail accounts.',
      'Adding predictable patterns like "Spring2026!" to a dictionary word.',
      'Relying solely on SMS text codes when an authenticator app or passkey is available.',
    ],
    defenseSteps: [
      'Generate unique 14+ character passwords or 4-word random passphrases via a password manager.',
      'Protect your primary email account with your strongest passphrase and hardware/app MFA.',
      'Rotate passwords immediately if a service reports a credential breach.',
    ],
    exampleScenario: {
      scenario:
        'Password: "Welcome2025!" used for both an online forum and a personal email inbox.',
      verdict:
        'Vulnerable — dictionary words plus a year are guessed quickly, and forum breaches expose your email.',
    },
  },
  {
    id: 'mod-social',
    title: 'Social Engineering & Pretexting Defenses',
    category: 'Social Engineering',
    estimatedMinutes: 4,
    summary:
      'Recognize psychological manipulation tactics including CEO fraud, fake IT helpdesks, and MFA push fatigue.',
    keySigns: [
      'Requests for secrecy ("Do not mention this transfer to finance yet").',
      'Repeated unexpected MFA approval prompts late at night.',
      'Caller claiming to be IT or bank fraud support asking you to read back a 6-digit verification code.',
    ],
    defenseSteps: [
      'Remember: legitimate support teams will NEVER ask for your password or one-time verification code.',
      'Deny any MFA prompt you did not initiate and change your password immediately.',
      'Establish out-of-band verification callbacks for financial or permission changes.',
    ],
    exampleScenario: {
      scenario:
        'WhatsApp message from someone using your manager’s photo asking you to buy 5 gift cards urgently for a client.',
      verdict:
        'Classic Pretexting Scam — impersonates authority with urgent, untraceable gift-card payment.',
    },
  },
  {
    id: 'mod-malware',
    title: 'Malware, Ransomware & File Verification',
    category: 'Malware Awareness',
    estimatedMinutes: 5,
    summary:
      'How malicious payloads arrive via disguised attachments and why cryptographic hashes verify integrity, not safety.',
    keySigns: [
      'Double file extensions like "Statement_2026.pdf.exe" or unexpected ZIP/ISO attachments.',
      'Office documents prompting you to "Enable Macros" or "Enable Content" to view text.',
      'Cracked software installers or browser extensions requesting excessive permissions.',
    ],
    defenseSteps: [
      'Enable file extension visibility in your operating system so true types are never hidden.',
      'Verify software downloads against official publisher SHA-256 checksums when provided.',
      'Maintain offline or cloud-versioned backups to recover cleanly from ransomware.',
    ],
    exampleScenario: {
      scenario:
        'Downloaded "Invoice_Details.pdf.exe" from an unknown email attachment.',
      verdict:
        'Critical Malware Risk — Windows executable disguised with a ".pdf" decoy name.',
    },
  },
  {
    id: 'mod-browsing',
    title: 'Safe Browsing & Network Hygiene',
    category: 'Safe Browsing',
    estimatedMinutes: 4,
    summary:
      'Protect browser sessions, manage extensions safely, and reduce risks on untrusted Wi-Fi networks.',
    keySigns: [
      'Browser warnings about invalid HTTPS certificates or deceptive websites.',
      'Pop-ups claiming your computer is infected and instructing you to call a toll-free number.',
      'Installing unvetted browser extensions with "Read and change all your data on all websites" access.',
    ],
    defenseSteps: [
      'Keep your browser updated—auto-updates patch active zero-day exploits quickly.',
      'Audit installed browser extensions quarterly and remove anything you do not actively trust.',
      'Avoid sensitive banking or admin logins on untrusted public Wi-Fi without a trusted VPN.',
    ],
    exampleScenario: {
      scenario:
        'Full-screen browser popup with loud audio claiming "Windows Defender Locked — Call Support Now".',
      verdict:
        'Tech Support Scareware — close the browser tab/process; never call the displayed number.',
    },
  },
];

export const QUIZ_QUESTIONS: QuizQuestion[] = [
  {
    id: 'q1',
    category: 'Phishing Awareness',
    question:
      'You receive an email from "security@paypa1-verify.com" warning your account will close in 2 hours unless you sign in via the link. What is the safest first step?',
    options: [
      'Click the link and check if the page has an HTTPS padlock.',
      'Ignore the link, open a new tab, and type paypal.com manually to check notifications.',
      'Reply to the email asking if it is legitimate.',
      'Forward your password to confirm account ownership.',
    ],
    correctIndex: 1,
    explanation:
      'Phishing sites routinely obtain HTTPS padlocks and spoof domains ("paypa1-verify.com"). Always navigate independently via a trusted URL or bookmark.',
  },
  {
    id: 'q2',
    category: 'Password Safety',
    question:
      'Which approach provides the strongest everyday protection against credential stuffing and brute-force attacks?',
    options: [
      'One 9-character password with symbols reused across your favorite apps.',
      'Changing your password every week by incrementing the number at the end.',
      'Unique 14+ character passwords stored in a password manager paired with app/passkey MFA.',
      'Writing passwords in an unencrypted plain-text file on your desktop.',
    ],
    correctIndex: 2,
    explanation:
      'Unique long passwords stop credential stuffing when one site is breached, and MFA blocks unauthorized logins even if a password leaks.',
  },
  {
    id: 'q3',
    category: 'Social Engineering',
    question:
      'Someone calling from "Your Bank Fraud Desk" says they blocked a suspicious transfer and asks you to read back the 6-digit SMS code just sent to your phone. What should you do?',
    options: [
      'Read the code so they can cancel the transfer quickly.',
      'Hang up immediately and call the official number on the back of your bank card.',
      'Ask them for your account balance to prove who they are.',
      'Send the code over WhatsApp instead.',
    ],
    correctIndex: 1,
    explanation:
      'Legitimate banks never ask for one-time verification codes. Attackers trigger password resets or transfers and trick victims into reading back the OTP.',
  },
  {
    id: 'q4',
    category: 'Malware Awareness',
    question:
      'If ThreatLens computes a SHA-256 hash for a downloaded file on your computer, what does that hash prove?',
    options: [
      'It guarantees the file is 100% free of viruses or malware.',
      'It removes any malicious macros hidden inside the file.',
      'It uniquely identifies the file’s exact bytes so you can compare it against a trusted official checksum.',
      'It encrypts the file with a secret key.',
    ],
    correctIndex: 2,
    explanation:
      'A SHA-256 hash is a cryptographic fingerprint used to verify file integrity against an official checksum; even malware has a valid SHA-256 hash.',
  },
  {
    id: 'q5',
    category: 'Safe Browsing',
    question:
      'A website shows a full-screen warning saying "Your PC is infected with 5 trojans — call Microsoft Support at 1-800-XXX-XXXX immediately." What is this?',
    options: [
      'An automatic operating system kernel scan.',
      'A browser-based tech support scareware scam.',
      'An official router firewall alert.',
      'A legitimate HTTPS certificate renewal prompt.',
    ],
    correctIndex: 1,
    explanation:
      'Websites cannot scan your local hard drive for trojans. Close the tab (or force-close the browser) and never call phone numbers in pop-up warnings.',
  },
];

function safeRead<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function safeWrite<T>(key: string, value: T): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore quota/storage errors in restricted browser modes
  }
}

export const storageService = {
  getSettings(): UserSettings {
    return { ...DEFAULT_SETTINGS, ...safeRead<Partial<UserSettings>>(STORAGE_KEYS.SETTINGS, {}) };
  },

  saveSettings(settings: UserSettings): void {
    safeWrite(STORAGE_KEYS.SETTINGS, settings);
  },

  getActivities(): ActivityLogEntry[] {
    return safeRead<ActivityLogEntry[]>(STORAGE_KEYS.ACTIVITIES, []);
  },

  addActivity(entry: Omit<ActivityLogEntry, 'id' | 'timestamp'>): ActivityLogEntry[] {
    const current = this.getActivities();
    const next: ActivityLogEntry[] = [
      {
        ...entry,
        id: `act-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: new Date().toISOString(),
      },
      ...current,
    ].slice(0, 50);
    safeWrite(STORAGE_KEYS.ACTIVITIES, next);
    return next;
  },

  clearActivities(): ActivityLogEntry[] {
    safeWrite(STORAGE_KEYS.ACTIVITIES, []);
    return [];
  },

  getChecklistIds(): string[] {
    return safeRead<string[]>(STORAGE_KEYS.CHECKLIST, ['https-only', 'os-firewall']);
  },

  saveChecklistIds(ids: string[]): void {
    safeWrite(STORAGE_KEYS.CHECKLIST, ids);
  },

  getCompletedModuleIds(): string[] {
    return safeRead<string[]>(STORAGE_KEYS.MODULES, ['mod-phishing']);
  },

  saveCompletedModuleIds(ids: string[]): void {
    safeWrite(STORAGE_KEYS.MODULES, ids);
  },

  getQuizBestScore(): number {
    return safeRead<number>(STORAGE_KEYS.QUIZ_BEST, 0);
  },

  saveQuizBestScore(scorePercent: number): number {
    const prev = this.getQuizBestScore();
    const best = Math.max(prev, scorePercent);
    safeWrite(STORAGE_KEYS.QUIZ_BEST, best);
    return best;
  },

  getAuthSession(): AuthSession | null {
    return safeRead<AuthSession | null>(STORAGE_KEYS.AUTH_SESSION, null);
  },

  saveAuthSession(session: AuthSession): void {
    safeWrite(STORAGE_KEYS.AUTH_SESSION, session);
  },

  clearAuthSession(): void {
    try {
      window.localStorage.removeItem(STORAGE_KEYS.AUTH_SESSION);
    } catch {
      // Ignore storage removal errors
    }
  },

  resetAllData(): void {
    safeWrite(STORAGE_KEYS.ACTIVITIES, []);
    safeWrite(STORAGE_KEYS.CHECKLIST, []);
    safeWrite(STORAGE_KEYS.MODULES, []);
    safeWrite(STORAGE_KEYS.QUIZ_BEST, 0);
    safeWrite(STORAGE_KEYS.SETTINGS, DEFAULT_SETTINGS);
    this.clearAuthSession();
  },
};

export function calculateSecurityScore(params: {
  isHttpsOrSecureContext: boolean;
  checklistCount: number;
  completedModulesCount: number;
  quizBestScore: number;
  totalScans: number;
}): SecurityScoreBreakdown {
  const connectionScore = params.isHttpsOrSecureContext ? 15 : 5;
  const checklistScore = Math.round(
    (Math.min(params.checklistCount, NETWORK_CHECKLIST_ITEMS.length) /
      NETWORK_CHECKLIST_ITEMS.length) *
      35
  );
  const modulePart =
    (Math.min(params.completedModulesCount, LEARNING_MODULES.length) /
      LEARNING_MODULES.length) *
    18;
  const quizPart = (Math.min(100, Math.max(0, params.quizBestScore)) / 100) * 12;
  const learningScore = Math.round(modulePart + quizPart);
  const hygieneScore = Math.min(20, params.totalScans * 4);

  return {
    total: Math.min(
      100,
      connectionScore + checklistScore + learningScore + hygieneScore
    ),
    connectionScore,
    checklistScore,
    learningScore,
    hygieneScore,
  };
}
