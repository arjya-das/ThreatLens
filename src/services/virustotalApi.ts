import {
  IntegrationStatus,
  MessageChannel,
  ThreatAnalysisResult,
  VirusTotalReport,
} from '../types/security';

export class ApiClientError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function parseApiResponse<T>(res: Response): Promise<T> {
  let body: Record<string, unknown> = {};
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
    body = {};
  }

  if (!res.ok) {
    const message =
      typeof body.error === 'string'
        ? body.error
        : `Request failed (HTTP ${res.status}). Please try again.`;
    const code = typeof body.code === 'string' ? body.code : 'REQUEST_ERROR';
    throw new ApiClientError(res.status, code, message);
  }

  return body as T;
}

export async function fetchIntegrationStatus(): Promise<IntegrationStatus> {
  const res = await fetch('/api/health/integrations');
  return parseApiResponse<IntegrationStatus>(res);
}

export async function lookupUrlReport(url: string): Promise<VirusTotalReport> {
  const res = await fetch('/api/virustotal/urls/lookup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });
  return parseApiResponse<VirusTotalReport>(res);
}

export async function scanUrlWithVirusTotal(
  url: string
): Promise<VirusTotalReport> {
  const res = await fetch('/api/virustotal/urls/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });
  return parseApiResponse<VirusTotalReport>(res);
}

export async function checkAnalysisStatus(
  analysisId: string,
  targetType: 'url' | 'file',
  target: string
): Promise<VirusTotalReport> {
  const params = new URLSearchParams({ targetType, target });
  const res = await fetch(
    `/api/virustotal/analyses/${encodeURIComponent(analysisId)}?${params.toString()}`
  );
  return parseApiResponse<VirusTotalReport>(res);
}

export async function lookupFileHashReport(
  sha256: string
): Promise<VirusTotalReport> {
  const res = await fetch(
    `/api/virustotal/files/${encodeURIComponent(sha256)}`
  );
  return parseApiResponse<VirusTotalReport>(res);
}

export async function uploadFileToVirusTotal(
  file: File,
  consent: boolean
): Promise<VirusTotalReport> {
  const form = new FormData();
  form.append('file', file);
  form.append('consent', consent ? 'true' : 'false');

  const res = await fetch('/api/virustotal/files/upload', {
    method: 'POST',
    body: form,
  });
  return parseApiResponse<VirusTotalReport>(res);
}

export async function lookupDomainReputation(
  domain: string
): Promise<VirusTotalReport> {
  const res = await fetch(
    `/api/virustotal/domains/${encodeURIComponent(domain)}`
  );
  return parseApiResponse<VirusTotalReport>(res);
}

export async function lookupIpReputation(
  ip: string
): Promise<VirusTotalReport> {
  const res = await fetch(`/api/virustotal/ip/${encodeURIComponent(ip)}`);
  return parseApiResponse<VirusTotalReport>(res);
}

export async function explainVirusTotalWithAi(
  report: VirusTotalReport
): Promise<string> {
  const res = await fetch('/api/ai/explain', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ report }),
  });
  const data = await parseApiResponse<{ explanation: string }>(res);
  return data.explanation;
}

export async function analyzeMessageWithServerAi(
  message: string,
  channel: MessageChannel
): Promise<ThreatAnalysisResult> {
  const res = await fetch('/api/ai/analyze-message', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message, channel }),
  });
  return parseApiResponse<ThreatAnalysisResult>(res);
}

export async function askAssistantServerAi(
  prompt: string
): Promise<{ reply: string; mode: 'gemini-api' }> {
  const res = await fetch('/api/ai/assistant', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ prompt }),
  });
  return parseApiResponse<{ reply: string; mode: 'gemini-api' }>(res);
}
