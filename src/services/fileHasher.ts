import { FileHashResult } from '../types/security';

const HIGH_RISK_EXTENSIONS = [
  'exe',
  'bat',
  'cmd',
  'scr',
  'ps1',
  'vbs',
  'js',
  'jse',
  'msi',
  'dll',
  'hta',
  'pif',
];

export async function computeFileSha256(file: File): Promise<FileHashResult> {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error(
      'Web Crypto API is unavailable in this browser context. Please use HTTPS or localhost.'
    );
  }

  const buffer = await file.arrayBuffer();
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const sha256 = hashArray
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const lowerName = file.name.toLowerCase();
  const dotParts = lowerName.split('.').filter(Boolean);
  const finalExt = dotParts.length > 1 ? dotParts[dotParts.length - 1] : '';
  const isDoubleExtension =
    dotParts.length >= 3 && HIGH_RISK_EXTENSIONS.includes(finalExt);

  let extensionRiskNote: string | null = null;
  if (isDoubleExtension) {
    extensionRiskNote = `Double extension detected (.${dotParts[dotParts.length - 2]}.${finalExt}). Attackers often disguise executables behind document or image names.`;
  } else if (HIGH_RISK_EXTENSIONS.includes(finalExt)) {
    extensionRiskNote = `Executable or script file extension (.${finalExt}). Only run files from verified publishers and scan with updated endpoint security.`;
  }

  return {
    fileName: file.name,
    fileSize: file.size,
    fileType: file.type || 'application/octet-stream',
    sha256,
    extensionRiskNote,
    isDoubleExtension,
    computedAt: new Date().toISOString(),
  };
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const index = Math.min(
    units.length - 1,
    Math.floor(Math.log(bytes) / Math.log(1024))
  );
  const value = bytes / Math.pow(1024, index);
  return `${value >= 10 || index === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[index]}`;
}
