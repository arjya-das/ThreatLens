import {
  MessageChannel,
  RiskLevel,
  ThreatAnalysisResult,
  UrlScanResult,
} from '../types/security';

const URGENCY_PHRASES = [
  'urgent',
  'immediately',
  'action required',
  'account suspended',
  'account locked',
  'will be closed',
  'within 24 hours',
  'within 12 hours',
  'final warning',
  'last chance',
  'expires today',
  'verify now',
  'confirm immediately',
  'unauthorized login',
  'unusual activity',
  'security alert',
];

const CREDENTIAL_PAYMENT_PHRASES = [
  'password',
  'passcode',
  'pin code',
  'otp',
  'one-time code',
  'verification code',
  '6-digit code',
  'security code',
  'social security',
  'ssn',
  'credit card',
  'debit card',
  'cvv',
  'bank account',
  'routing number',
  'wire transfer',
  'gift card',
  'itunes card',
  'google play card',
  'seed phrase',
  'recovery phrase',
  'crypto wallet',
  'bitcoin',
  'send money',
  'pay fee',
  'customs fee',
  'processing fee',
];

const LURE_IMPERSONATION_PHRASES = [
  'congratulations',
  'you have won',
  'claim your prize',
  'lottery',
  'inheritance',
  'tax refund',
  'irs',
  'fedex',
  'usps',
  'dhl',
  'ups delivery',
  'package on hold',
  'unable to deliver',
  'apple support',
  'microsoft support',
  'paypal',
  'amazon',
  'netflix',
  'ceo',
  'hr department',
  'click the link below',
  'tap here to verify',
];

const SHORTENER_DOMAINS = [
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
];

const SUSPICIOUS_TLDS = [
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'zip',
  'mov',
  'work',
  'rest',
  'cam',
  'loan',
];

const KNOWN_BRANDS = [
  'google',
  'microsoft',
  'apple',
  'amazon',
  'paypal',
  'netflix',
  'facebook',
  'instagram',
  'whatsapp',
  'linkedin',
  'chase',
  'bankofamerica',
  'wellsfargo',
  'citibank',
  'coinbase',
  'binance',
  'github',
  'dropbox',
  'adobe',
  'stripe',
];

function extractUrls(text: string): string[] {
  const regex = /(https?:\/\/[^\s]+|www\.[^\s]+)/gi;
  return text.match(regex) ?? [];
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    Array(n + 1).fill(0)
  );
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export async function analyzeSuspiciousMessage(
  message: string,
  channel: MessageChannel
): Promise<ThreatAnalysisResult> {
  // Brief async pause for clear loading feedback; ready to swap in backend Gemini endpoint later.
  await new Promise((resolve) => setTimeout(resolve, 450));

  const lower = message.toLowerCase();
  const matchedPhrases = new Set<string>();
  const indicators: ThreatAnalysisResult['indicators'] = [];
  let score = 0;

  const urgencyHits = URGENCY_PHRASES.filter((phrase) => lower.includes(phrase));
  if (urgencyHits.length > 0) {
    urgencyHits.forEach((p) => matchedPhrases.add(p));
    score += Math.min(30, urgencyHits.length * 14);
    indicators.push({
      label: 'Artificial Urgency & Pressure',
      detail: `Uses time-pressured language (${urgencyHits.slice(0, 3).join(', ')}) designed to bypass careful verification.`,
      severity: urgencyHits.length > 1 ? 'danger' : 'warning',
    });
  }

  const credentialHits = CREDENTIAL_PAYMENT_PHRASES.filter((phrase) =>
    lower.includes(phrase)
  );
  if (credentialHits.length > 0) {
    credentialHits.forEach((p) => matchedPhrases.add(p));
    score += Math.min(40, credentialHits.length * 18);
    indicators.push({
      label: 'Sensitive Data or Payment Request',
      detail: `Asks for credentials, verification codes, or financial details (${credentialHits.slice(0, 3).join(', ')}).`,
      severity: 'danger',
    });
  }

  const lureHits = LURE_IMPERSONATION_PHRASES.filter((phrase) =>
    lower.includes(phrase)
  );
  if (lureHits.length > 0) {
    lureHits.forEach((p) => matchedPhrases.add(p));
    score += Math.min(25, lureHits.length * 12);
    indicators.push({
      label: 'Brand Impersonation or Reward Lure',
      detail: `References a well-known brand, delivery notice, or prize claim (${lureHits.slice(0, 3).join(', ')}).`,
      severity: 'warning',
    });
  }

  const urls = extractUrls(message);
  if (urls.length > 0) {
    let hasSuspiciousUrl = false;
    for (const rawUrl of urls) {
      const lowerUrl = rawUrl.toLowerCase();
      if (lowerUrl.startsWith('http://')) {
        hasSuspiciousUrl = true;
        matchedPhrases.add(rawUrl);
        score += 15;
      }
      if (SHORTENER_DOMAINS.some((s) => lowerUrl.includes(s))) {
        hasSuspiciousUrl = true;
        matchedPhrases.add(rawUrl);
        score += 18;
      }
      if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(lowerUrl)) {
        hasSuspiciousUrl = true;
        matchedPhrases.add(rawUrl);
        score += 25;
      }
    }
    indicators.push({
      label: hasSuspiciousUrl ? 'Suspicious Embedded Link' : 'Contains External Link',
      detail: hasSuspiciousUrl
        ? 'Contains an unencrypted HTTP link, URL shortener, or direct IP address that hides the true destination.'
        : `Includes ${urls.length} external link${urls.length > 1 ? 's' : ''}. Inspect the destination domain carefully before clicking.`,
      severity: hasSuspiciousUrl ? 'danger' : 'info',
    });
    if (!hasSuspiciousUrl) score += 8;
  }

  if (channel === 'sms' && /(reply stop|txt|bit\.ly|delivery|suspended)/i.test(message)) {
    score += 10;
  }

  if (/[!]{2,}/.test(message) || /\b[A-Z]{5,}\b/.test(message)) {
    score += 8;
    indicators.push({
      label: 'Aggressive Formatting',
      detail: 'Excessive capitalization or exclamation marks are common in social-engineering lures.',
      severity: 'info',
    });
  }

  const boundedScore = Math.min(100, Math.max(0, score));
  let riskLevel: RiskLevel = 'Low';
  if (boundedScore >= 75) riskLevel = 'Critical';
  else if (boundedScore >= 50) riskLevel = 'High';
  else if (boundedScore >= 25) riskLevel = 'Medium';

  if (indicators.length === 0) {
    indicators.push({
      label: 'No Common Scam Patterns Matched',
      detail: 'Local heuristic rules did not detect urgent threats, credential requests, or suspicious links.',
      severity: 'info',
    });
  }

  const explanation =
    riskLevel === 'Critical' || riskLevel === 'High'
      ? `This ${channel.toUpperCase()} message exhibits strong social-engineering patterns (${indicators.length} indicator${indicators.length > 1 ? 's' : ''} triggered). Attackers frequently combine urgency with credential or link traps to steal accounts.`
      : riskLevel === 'Medium'
      ? `This ${channel.toUpperCase()} message contains moderate warning signs. Verify the sender through an independent, trusted channel before taking any action.`
      : `No obvious phishing or scam keywords were detected by local pattern analysis. Still verify unexpected requests independently, especially if they originate from an unknown sender.`;

  const recommendedActions =
    riskLevel === 'Low'
      ? [
          'Confirm the sender address or phone number matches an official contact.',
          'Avoid sharing passwords, one-time passcodes, or financial details over messaging apps.',
          'When in doubt, navigate directly to the organization’s official website instead of using message links.',
        ]
      : [
          'Do not click any links, download attachments, or reply with personal or security codes.',
          'Contact the organization directly using the official phone number or website you type yourself.',
          'Block the sender and report the message as spam or phishing inside your messaging or email client.',
          'If you already clicked a link or entered a password, change that password immediately and enable MFA.',
        ];

  return {
    riskLevel,
    riskScore: boundedScore,
    channel,
    analysisMode: 'local-heuristic',
    suspiciousPhrases: Array.from(matchedPhrases),
    indicators,
    explanation,
    recommendedActions,
    checkedAt: new Date().toISOString(),
  };
}

export async function analyzeUrlPattern(rawInput: string): Promise<UrlScanResult> {
  await new Promise((resolve) => setTimeout(resolve, 420));

  const trimmed = rawInput.trim();
  const normalizedInput = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  const parsed = new URL(normalizedInput);
  const hostname = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol.toLowerCase();
  const parts = hostname.split('.').filter(Boolean);
  const tld = parts.length > 1 ? parts[parts.length - 1] : '';

  const findings: UrlScanResult['patternFindings'] = [];
  const impersonationTargets = new Set<string>();
  let score = 0;

  const httpsAvailable = protocol === 'https:';
  if (!httpsAvailable) {
    score += 28;
    findings.push({
      label: 'Missing HTTPS Encryption',
      detail: 'Uses unencrypted HTTP. Data sent to or from this page can be intercepted or altered in transit.',
      severity: 'danger',
    });
  } else {
    findings.push({
      label: 'HTTPS Transport Present',
      detail: 'The URL specifies HTTPS encryption. Note that phishing sites can also use HTTPS certificates.',
      severity: 'safe',
    });
  }

  // Check IP literal hostname
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
    score += 35;
    findings.push({
      label: 'Raw IP Address Hostname',
      detail: 'Legitimate consumer services almost never host login or payment portals on bare IP addresses.',
      severity: 'danger',
    });
  }

  // Check '@' credential trick
  if (trimmed.includes('@')) {
    score += 35;
    findings.push({
      label: 'Userinfo (@) Obfuscation',
      detail: 'URLs containing "@" can disguise the real destination host after the "@" symbol.',
      severity: 'danger',
    });
  }

  // Check Punycode IDN homograph indicator
  if (hostname.includes('xn--')) {
    score += 30;
    findings.push({
      label: 'Punycode Internationalized Domain',
      detail: 'Contains "xn--" encoding, which is sometimes abused in homograph attacks to mimic familiar letters.',
      severity: 'warning',
    });
  }

  // Excessive subdomains
  if (parts.length >= 4) {
    score += 18;
    findings.push({
      label: 'Deep Subdomain Nesting',
      detail: `Hostname has ${parts.length} domain labels (${hostname}). Attackers often prepend trusted brand names as subdomains.`,
      severity: 'warning',
    });
  }

  // Suspicious TLDs
  if (SUSPICIOUS_TLDS.includes(tld)) {
    score += 20;
    findings.push({
      label: `High-Abuse Top-Level Domain (.${tld})`,
      detail: `The .${tld} extension is frequently seen in disposable phishing campaigns.`,
      severity: 'warning',
    });
  }

  // URL shortener check
  if (SHORTENER_DOMAINS.includes(hostname)) {
    score += 22;
    findings.push({
      label: 'URL Shortener Detected',
      detail: 'Shortened links mask the final destination domain until redirected.',
      severity: 'warning',
    });
  }

  // Phishing keywords in domain/path
  const authKeywords = ['login', 'signin', 'verify', 'secure', 'account', 'update', 'wallet', 'support', 'billing'];
  const pathAndHost = `${hostname}${parsed.pathname.toLowerCase()}`;
  const keywordHits = authKeywords.filter((kw) => pathAndHost.includes(kw));
  if (keywordHits.length >= 2 || (keywordHits.length >= 1 && parts.length >= 3)) {
    score += 15;
    findings.push({
      label: 'Credential-Themed URL Keywords',
      detail: `Contains sensitive action terms (${keywordHits.join(', ')}) combined with multi-part naming.`,
      severity: 'warning',
    });
  }

  // Brand impersonation & typosquatting inspection
  const registrableCore = parts.length >= 2 ? parts[parts.length - 2] : hostname;
  const fullHostNoDots = hostname.replace(/\./g, '');
  const homoglyphHost = normalizeHomoglyphs(hostname);

  for (const brand of KNOWN_BRANDS) {
    const exactOfficial =
      hostname === `${brand}.com` ||
      hostname.endsWith(`.${brand}.com`) ||
      hostname === `${brand}.org` ||
      hostname.endsWith(`.${brand}.org`);

    if (exactOfficial) continue;

    if (
      hostname.includes(brand) ||
      homoglyphHost.includes(brand) ||
      (registrableCore.length >= 4 &&
        Math.abs(registrableCore.length - brand.length) <= 2 &&
        levenshtein(normalizeHomoglyphs(registrableCore), brand) <= 2 &&
        normalizeHomoglyphs(registrableCore) !== brand)
    ) {
      impersonationTargets.add(brand);
    } else if (
      fullHostNoDots.includes(brand) &&
      !hostname.endsWith(`.${brand}.com`)
    ) {
      impersonationTargets.add(brand);
    }
  }

  if (impersonationTargets.size > 0) {
    const targets = Array.from(impersonationTargets);
    score += 40;
    findings.push({
      label: 'Potential Brand Impersonation',
      detail: `Hostname closely resembles or embeds protected brand name(s): ${targets.join(', ')} on a non-official domain.`,
      severity: 'danger',
    });
  }

  if (parsed.pathname.length + parsed.search.length > 110) {
    score += 10;
    findings.push({
      label: 'Unusually Long URL Path or Query',
      detail: 'Long query strings or tracking parameters can obscure redirection targets.',
      severity: 'warning',
    });
  }

  const boundedScore = Math.min(100, Math.max(0, score));
  let riskLevel: RiskLevel = 'Low';
  if (boundedScore >= 75) riskLevel = 'Critical';
  else if (boundedScore >= 45) riskLevel = 'High';
  else if (boundedScore >= 20) riskLevel = 'Medium';

  const explanation =
    riskLevel === 'Low'
      ? 'Local pattern inspection did not detect common phishing obfuscation or typosquatting indicators. Always verify the domain spelling and use an external threat-intelligence lookup for unknown links.'
      : `Local structural inspection flagged ${findings.filter((f) => f.severity !== 'safe').length} risk indicator(s) on ${hostname}. Do not enter credentials unless you independently confirm this domain belongs to the legitimate organization.`;

  const recommendedActions =
    riskLevel === 'Low'
      ? [
          'Double-check the exact spelling of the domain name in your browser address bar.',
          'Avoid signing in through emailed links; use bookmarks or type the official domain manually.',
          'Connect a server-side threat intelligence provider in Settings for live URL reputation lookups.',
        ]
      : [
          'Do not open the link or submit passwords, MFA codes, or payment information.',
          'Navigate to the official site manually using a trusted bookmark or search.',
          'Report the suspicious URL to your IT security team or browser phishing protection service.',
        ];

  return {
    originalInput: rawInput,
    normalizedUrl: parsed.toString(),
    hostname,
    protocol: protocol.replace(':', '').toUpperCase(),
    port: parsed.port || (httpsAvailable ? '443' : '80'),
    pathname: parsed.pathname || '/',
    tld: tld || 'N/A',
    riskLevel,
    riskScore: boundedScore,
    httpsAvailable,
    impersonationTargets: Array.from(impersonationTargets),
    patternFindings: findings,
    reputationStatus:
      'External threat intelligence service not configured — showing local structural & impersonation inspection only.',
    explanation,
    recommendedActions,
    scannedAt: new Date().toISOString(),
  };
}

const ASSISTANT_TOPICS: {
  keywords: string[];
  answer: string;
}[] = [
  {
    keywords: ['phish', 'email', 'smish', 'link', 'scam', 'impersonat'],
    answer:
      'To spot phishing reliably:\n1. Inspect the actual sender domain and destination URL—look for subtle character swaps (like "rn" instead of "m" or extra subdomains).\n2. Treat artificial urgency ("account locked in 24 hours") as a primary red flag.\n3. Never enter passwords or 6-digit MFA codes after clicking a link in an unexpected message; open a new tab and type the official domain yourself.\n4. Enable phishing-resistant MFA (passkeys or hardware security keys) on critical accounts.',
  },
  {
    keywords: ['password', 'passphrase', 'mfa', '2fa', 'authenticator', 'login'],
    answer:
      'Strong account authentication combines two layers:\n1. Unique Passphrases: Use a different 14+ character passphrase (or random password from a password manager) for every account so one breach cannot compromise others.\n2. Multi-Factor Authentication (MFA): Prefer authenticator apps or hardware passkeys over SMS text codes, which are vulnerable to SIM-swapping.\n3. Never reuse your primary email password anywhere else, since email resets unlock most other accounts.',
  },
  {
    keywords: ['wifi', 'wi-fi', 'vpn', 'public', 'network', 'router', 'dns'],
    answer:
      'For safer networking on home and public networks:\n1. On public Wi-Fi, verify websites use HTTPS, turn off automatic Wi-Fi joining and file sharing, and use a reputable VPN for sensitive traffic.\n2. On your home router, enable WPA3 (or WPA2-AES), change the default admin password, and keep router firmware updated.\n3. Consider enabling DNS-over-HTTPS (DoH) in your browser or OS to protect DNS lookups from local eavesdropping.',
  },
  {
    keywords: ['malware', 'ransomware', 'virus', 'file', 'download', 'attachment', 'hash', 'sha'],
    answer:
      'Defending against malware and ransomware:\n1. Only download software from verified vendor websites or official app stores.\n2. Watch out for disguised double extensions (such as "invoice.pdf.exe") or macro-enabled Office documents from unknown senders.\n3. Remember that a SHA-256 hash verifies file integrity against an official checksum—it does not prove a file is safe on its own.\n4. Keep automated OS/browser updates on and maintain offline or immutable backups of important files.',
  },
  {
    keywords: ['breach', 'hacked', 'compromised', 'stolen', 'account', 'recovery'],
    answer:
      'If you suspect an account or device was compromised:\n1. Disconnect from the internet if active malware is suspected, then run a full scan with an updated endpoint antivirus.\n2. From a clean device, change the compromised password immediately and revoke all active sessions ("Sign out of all devices").\n3. Check email forwarding rules and recovery phone/email settings for unauthorized changes.\n4. Enable MFA and monitor financial statements or freeze credit if sensitive identity data was exposed.',
  },
  {
    keywords: ['social engineering', 'pretext', 'ceo', 'phone', 'call', 'vishing'],
    answer:
      'Social engineering targets human trust rather than software flaws:\n1. Attackers often impersonate IT support, banks, delivery carriers, or executives requesting urgent wire transfers or MFA approvals.\n2. Always verify unusual requests using a known, independent phone number or internal directory—never the contact details provided in the suspicious message.\n3. Never approve unexpected MFA push notifications ("MFA fatigue" attacks); deny them and reset your password immediately.',
  },
];

export async function askSecurityAssistant(
  question: string,
  geminiEndpointUrl?: string
): Promise<{ reply: string; mode: 'local-knowledge' | 'gemini-api' }> {
  // Future hook: if a backend proxy route is configured, call server-side Gemini endpoint here.
  // Never store or call API keys directly from the browser.
  if (geminiEndpointUrl && geminiEndpointUrl.trim().startsWith('/api/')) {
    try {
      const response = await fetch(geminiEndpointUrl.trim(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prompt: question }),
      });
      if (response.ok) {
        const data = (await response.json()) as { reply?: string };
        if (data.reply) {
          return { reply: data.reply, mode: 'gemini-api' };
        }
      }
    } catch {
      // Gracefully fall back to local cybersecurity knowledge engine when backend route is not yet mounted.
    }
  }

  await new Promise((resolve) => setTimeout(resolve, 480));

  const lower = question.toLowerCase();
  const matched = ASSISTANT_TOPICS.find((topic) =>
    topic.keywords.some((kw) => lower.includes(kw))
  );

  if (matched) {
    return {
      reply: matched.answer,
      mode: 'local-knowledge',
    };
  }

  return {
    reply:
      'Here is a practical cybersecurity baseline for that topic:\n1. Apply the principle of least privilege—only grant apps and accounts the permissions they strictly need.\n2. Keep operating systems, browsers, and extensions updated to patch known vulnerabilities.\n3. Verify unexpected requests out-of-band before clicking links, downloading files, or approving sign-ins.\n\nYou can also ask me specifically about phishing, password/MFA hygiene, public Wi-Fi safety, ransomware protection, or account breach recovery. (Live generative answers will activate once a server-side Gemini API endpoint is connected in Settings.)',
    mode: 'local-knowledge',
  };
}
