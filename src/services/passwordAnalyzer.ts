import { PasswordAnalysis, PasswordStrengthLabel } from '../types/security';

const COMMON_WEAK_TOKENS = [
  'password',
  'pass123',
  'admin',
  'welcome',
  'qwerty',
  'asdfgh',
  'zxcvbn',
  'letmein',
  'iloveyou',
  'sunshine',
  'princess',
  'football',
  'monkey',
  'dragon',
  '123456',
  '654321',
  '111111',
  '000000',
  'abc123',
  'cybershield',
  'threatlens',
];

function hasKeyboardOrNumericSequence(password: string): boolean {
  const lower = password.toLowerCase();
  const sequences = [
    '0123456789',
    '9876543210',
    'abcdefghijklmnopqrstuvwxyz',
    'qwertyuiop',
    'asdfghjkl',
    'zxcvbnm',
  ];

  for (const seq of sequences) {
    for (let i = 0; i <= seq.length - 4; i++) {
      if (lower.includes(seq.slice(i, i + 4))) {
        return true;
      }
    }
  }
  return false;
}

function formatCrackEstimate(entropyBits: number): string {
  // Assumes an offline high-speed GPU cracking cluster (~10^10 guesses/sec)
  if (entropyBits < 28) return 'Under 1 second';
  if (entropyBits < 36) return 'Minutes to hours';
  if (entropyBits < 48) return 'Days to weeks';
  if (entropyBits < 60) return 'Months to several years';
  if (entropyBits < 75) return 'Centuries';
  return 'Thousands of years+';
}

export function analyzePasswordLocally(password: string): PasswordAnalysis {
  const length = password.length;
  const hasLowercase = /[a-z]/.test(password);
  const hasUppercase = /[A-Z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLowercase) poolSize += 26;
  if (hasUppercase) poolSize += 26;
  if (hasNumber) poolSize += 10;
  if (hasSymbol) poolSize += 32;

  const rawEntropy = length > 0 && poolSize > 0 ? length * Math.log2(poolSize) : 0;

  const lower = password.toLowerCase();
  const matchedCommon = COMMON_WEAK_TOKENS.filter((token) =>
    lower.includes(token)
  );
  const hasRepeatedChars = /(.)\1{2,}/.test(password);
  const hasSequence = hasKeyboardOrNumericSequence(password);
  const hasYearPattern = /(19\d{2}|20[0-2]\d)/.test(password);

  let penaltyBits = 0;
  const weaknesses: string[] = [];
  const recommendations: string[] = [];

  if (length < 8) {
    weaknesses.push('Too short (under 8 characters) — vulnerable to rapid brute-force attacks.');
    recommendations.push('Use at least 12–16 characters, or a 4-word random passphrase.');
  } else if (length < 12) {
    weaknesses.push('Moderate length (8–11 characters) — increasing length boosts resistance exponentially.');
    recommendations.push('Extend length to 14+ characters for high-value accounts.');
  }

  if (!hasLowercase) {
    weaknesses.push('No lowercase letters included.');
    recommendations.push('Mix lowercase and uppercase letters.');
  }
  if (!hasUppercase) {
    weaknesses.push('No uppercase letters included.');
    recommendations.push('Include uppercase characters outside just the first letter.');
  }
  if (!hasNumber) {
    weaknesses.push('No numbers included.');
    recommendations.push('Add unpredictable digits rather than trailing years.');
  }
  if (!hasSymbol) {
    weaknesses.push('No special symbols included.');
    recommendations.push('Include symbols (such as !, #, %, &) to widen the character pool.');
  }

  if (matchedCommon.length > 0) {
    penaltyBits += 22;
    weaknesses.push(
      `Contains common dictionary or leaked pattern ("${matchedCommon[0]}").`
    );
    recommendations.push('Avoid common words, names, or predictable substitutions.');
  }

  if (hasSequence) {
    penaltyBits += 16;
    weaknesses.push('Contains predictable keyboard or sequential characters (e.g., "1234" or "qwer").');
    recommendations.push('Replace sequential patterns with unrelated random words or characters.');
  }

  if (hasRepeatedChars) {
    penaltyBits += 10;
    weaknesses.push('Contains 3 or more identical consecutive characters.');
    recommendations.push('Avoid repeating characters like "aaa" or "111".');
  }

  if (hasYearPattern) {
    penaltyBits += 8;
    weaknesses.push('Contains a 4-digit year pattern, which attackers routinely test first.');
    recommendations.push('Remove birth years or calendar years from passwords.');
  }

  const uniqueRatio = length > 0 ? new Set(password).size / length : 1;
  if (length >= 6 && uniqueRatio < 0.5) {
    penaltyBits += 12;
    weaknesses.push('Low character variety relative to total length.');
  }

  const effectiveEntropy = Math.max(0, Math.round(rawEntropy - penaltyBits));

  let score = 0;
  if (length > 0) {
    score = Math.min(100, Math.round((effectiveEntropy / 82) * 100));
    if (length < 8) score = Math.min(score, 32);
    if (matchedCommon.length > 0 && length < 12) score = Math.min(score, 35);
  }

  let strengthLabel: PasswordStrengthLabel = 'Very Weak';
  if (score >= 82) strengthLabel = 'Very Strong';
  else if (score >= 65) strengthLabel = 'Strong';
  else if (score >= 45) strengthLabel = 'Fair';
  else if (score >= 25) strengthLabel = 'Weak';

  if (recommendations.length === 0 && length >= 12) {
    recommendations.push(
      'Strong structure. Ensure this password is unique and never reused across other websites.',
      'Pair this account with Multi-Factor Authentication (authenticator app or passkey).'
    );
  } else if (length > 0) {
    recommendations.push('Store unique passwords in a reputable password manager.');
  }

  return {
    score,
    strengthLabel,
    entropyBits: effectiveEntropy,
    crackTimeEstimate: length === 0 ? '—' : formatCrackEstimate(effectiveEntropy),
    poolSize,
    length,
    checks: {
      minLength: length >= 8,
      recommendedLength: length >= 14,
      hasLowercase,
      hasUppercase,
      hasNumber,
      hasSymbol,
      noCommonPattern: matchedCommon.length === 0 && !hasSequence,
    },
    weaknesses,
    recommendations: Array.from(new Set(recommendations)),
  };
}

export function generateSecurePassword(length = 16): string {
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+?';
  const all = lower + upper + digits + symbols;

  const array = new Uint32Array(length);
  window.crypto.getRandomValues(array);

  const chars: string[] = [
    lower[array[0] % lower.length],
    upper[array[1] % upper.length],
    digits[array[2] % digits.length],
    symbols[array[3] % symbols.length],
  ];

  for (let i = 4; i < length; i++) {
    chars.push(all[array[i] % all.length]);
  }

  // Fisher-Yates shuffle using crypto randomness
  const shuffleBytes = new Uint32Array(chars.length);
  window.crypto.getRandomValues(shuffleBytes);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = shuffleBytes[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join('');
}
