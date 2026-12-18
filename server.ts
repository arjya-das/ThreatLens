import 'dotenv/config';
import express, { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { GoogleGenAI } from '@google/genai';

const PORT = Number(process.env.PORT) || 3000;
const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const MAX_UPLOAD_BYTES = 32 * 1024 * 1024; // 32 MB standard VirusTotal upload limit
const VT_POLL_INTERVAL_MS = Number(process.env.VT_POLL_INTERVAL_MS) || 2500;
const VT_POLL_TIMEOUT_MS = Number(process.env.VT_POLL_TIMEOUT_MS) || 25000;

type VtRiskClassification = 'HIGH RISK' | 'MEDIUM RISK' | 'LOW RISK' | 'UNKNOWN';

interface VtEngineResult {
  engine: string;
  category: string;
  result: string;
  method: string;
}

interface VtStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
  totalEngines: number;
}

interface NormalizedVtReport {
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

class ApiHttpError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function getVtApiKey(): string {
  const key = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!key || key === 'your_api_key_here') {
    throw new ApiHttpError(
      503,
      'MISSING_VT_API_KEY',
      'VirusTotal API key (VIRUSTOTAL_API_KEY) is not configured on the server. Add it to your server secrets to enable live threat scanning.'
    );
  }
  return key;
}

function getGeminiClient(): GoogleGenAI {
  const key = process.env.GEMINI_API_KEY?.trim();
  if (!key || key === 'MY_GEMINI_API_KEY') {
    throw new ApiHttpError(
      503,
      'MISSING_GEMINI_API_KEY',
      'Gemini API key (GEMINI_API_KEY) is not configured on the server. Configure it in Settings > Secrets to enable AI analysis.'
    );
  }
  return new GoogleGenAI({
    apiKey: key,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function classifyRisk(
  hasReport: boolean,
  status: string,
  stats: VtStats
): VtRiskClassification {
  if (!hasReport || status !== 'completed' || stats.totalEngines === 0) {
    return 'UNKNOWN';
  }
  if (stats.malicious >= 2) {
    return 'HIGH RISK';
  }
  if (stats.malicious === 1 || stats.suspicious >= 1) {
    return 'MEDIUM RISK';
  }
  return 'LOW RISK';
}

function normalizeStats(rawStats: Record<string, unknown> | undefined): VtStats {
  const malicious = Number(rawStats?.malicious ?? 0) || 0;
  const suspicious = Number(rawStats?.suspicious ?? 0) || 0;
  const harmless = Number(rawStats?.harmless ?? 0) || 0;
  const undetected = Number(rawStats?.undetected ?? 0) || 0;
  const timeout = Number(rawStats?.timeout ?? 0) || 0;
  const totalEngines = malicious + suspicious + harmless + undetected + timeout;
  return {
    malicious,
    suspicious,
    harmless,
    undetected,
    timeout,
    totalEngines,
  };
}

function normalizeEngineResults(
  rawResults: Record<string, Record<string, unknown>> | undefined
): VtEngineResult[] {
  if (!rawResults || typeof rawResults !== 'object') return [];

  const priority: Record<string, number> = {
    malicious: 0,
    suspicious: 1,
    harmless: 2,
    undetected: 3,
  };

  return Object.entries(rawResults)
    .map(([engine, info]) => ({
      engine,
      category: String(info?.category ?? 'undetected'),
      result: info?.result ? String(info.result) : String(info?.category ?? 'clean'),
      method: info?.method ? String(info.method) : 'signature',
    }))
    .sort((a, b) => {
      const pa = priority[a.category] ?? 4;
      const pb = priority[b.category] ?? 4;
      if (pa !== pb) return pa - pb;
      return a.engine.localeCompare(b.engine);
    });
}

function epochToIso(epochSeconds: unknown): string | null {
  if (typeof epochSeconds !== 'number' || !Number.isFinite(epochSeconds)) {
    return null;
  }
  return new Date(epochSeconds * 1000).toISOString();
}

function normalizeVtObjectReport(
  targetType: 'url' | 'file' | 'domain' | 'ip',
  target: string,
  vtData: Record<string, unknown>
): NormalizedVtReport {
  const attrs = (vtData?.attributes ?? {}) as Record<string, unknown>;
  const rawStats = (attrs.last_analysis_stats ?? attrs.stats) as
    | Record<string, unknown>
    | undefined;
  const stats = normalizeStats(rawStats);
  const rawResults = (attrs.last_analysis_results ?? attrs.results) as
    | Record<string, Record<string, unknown>>
    | undefined;
  const engineResults = normalizeEngineResults(rawResults);

  const status = attrs.status
    ? String(attrs.status)
    : stats.totalEngines > 0
    ? 'completed'
    : 'unknown';

  const hasReport = stats.totalEngines > 0;
  const riskClassification = classifyRisk(hasReport, status, stats);

  const rawCategories = attrs.categories as Record<string, string> | undefined;
  const categories =
    rawCategories && typeof rawCategories === 'object'
      ? Array.from(new Set(Object.values(rawCategories).filter(Boolean)))
      : [];

  const technicalDetails: Record<string, unknown> = {
    vtId: vtData?.id ?? null,
    vtType: vtData?.type ?? targetType,
  };

  if (attrs.registrar) technicalDetails.registrar = attrs.registrar;
  if (attrs.creation_date) technicalDetails.creationDate = epochToIso(attrs.creation_date);
  if (attrs.last_https_certificate_date) {
    technicalDetails.lastHttpsCertDate = epochToIso(attrs.last_https_certificate_date);
  }
  if (attrs.last_final_url) technicalDetails.finalUrl = attrs.last_final_url;
  if (attrs.title) technicalDetails.pageTitle = attrs.title;
  if (attrs.meaningful_name) technicalDetails.meaningfulName = attrs.meaningful_name;
  if (attrs.type_description) technicalDetails.typeDescription = attrs.type_description;
  if (attrs.magic) technicalDetails.magic = attrs.magic;
  if (attrs.md5) technicalDetails.md5 = attrs.md5;
  if (attrs.sha1) technicalDetails.sha1 = attrs.sha1;
  if (attrs.regional_internet_registry) {
    technicalDetails.rir = attrs.regional_internet_registry;
  }

  return {
    hasReport,
    targetType,
    target,
    status,
    stats,
    riskClassification,
    lastAnalysisDate: epochToIso(attrs.last_analysis_date ?? attrs.date),
    reputation:
      typeof attrs.reputation === 'number' ? attrs.reputation : null,
    categories,
    country: attrs.country ? String(attrs.country) : null,
    network: attrs.network ? String(attrs.network) : null,
    asn: typeof attrs.asn === 'number' ? attrs.asn : null,
    asOwner: attrs.as_owner ? String(attrs.as_owner) : null,
    fileType: attrs.type_description
      ? String(attrs.type_description)
      : attrs.type_tag
      ? String(attrs.type_tag)
      : null,
    fileName: attrs.meaningful_name ? String(attrs.meaningful_name) : null,
    sha256: attrs.sha256 ? String(attrs.sha256) : null,
    engineResults,
    technicalDetails,
  };
}

function mapVtError(status: number, context: string): ApiHttpError {
  if (status === 400) {
    return new ApiHttpError(
      400,
      'VT_BAD_REQUEST',
      `VirusTotal rejected the ${context} format. Please verify your input and try again.`
    );
  }
  if (status === 401) {
    return new ApiHttpError(
      401,
      'VT_UNAUTHORIZED',
      'VirusTotal rejected the API credentials (HTTP 401). Verify VIRUSTOTAL_API_KEY in server configuration.'
    );
  }
  if (status === 403) {
    return new ApiHttpError(
      403,
      'VT_FORBIDDEN',
      'VirusTotal API permission denied (HTTP 403). Confirm your API key permits this endpoint.'
    );
  }
  if (status === 404) {
    return new ApiHttpError(
      404,
      'VT_NOT_FOUND',
      `No existing VirusTotal report was found for this ${context}.`
    );
  }
  if (status === 429) {
    return new ApiHttpError(
      429,
      'VT_RATE_LIMIT',
      'VirusTotal API rate limit reached (HTTP 429). Please wait 30–60 seconds before running another check.'
    );
  }
  return new ApiHttpError(
    502,
    'VT_UPSTREAM_ERROR',
    `VirusTotal returned an unexpected server response (HTTP ${status}). Please try again shortly.`
  );
}

async function vtFetchJson(
  endpointPath: string,
  options: RequestInit,
  apiKey: string,
  context: string
): Promise<Record<string, unknown>> {
  let response: globalThis.Response;
  try {
    response = await fetch(`${VT_BASE_URL}${endpointPath}`, {
      ...options,
      headers: {
        ...(options.headers ?? {}),
        'x-apikey': apiKey,
        Accept: 'application/json',
      },
    });
  } catch {
    throw new ApiHttpError(
      502,
      'VT_NETWORK_ERROR',
      'Network error while connecting to VirusTotal. Check server internet connectivity and retry.'
    );
  }

  if (!response.ok) {
    throw mapVtError(response.status, context);
  }

  try {
    return (await response.json()) as Record<string, unknown>;
  } catch {
    throw new ApiHttpError(
      502,
      'VT_INVALID_JSON',
      'Received an unreadable response from VirusTotal.'
    );
  }
}

async function pollAnalysisReport(
  analysisId: string,
  targetType: 'url' | 'file',
  target: string,
  apiKey: string
): Promise<NormalizedVtReport> {
  const startedAt = Date.now();
  let lastReport: NormalizedVtReport | null = null;

  while (Date.now() - startedAt < VT_POLL_TIMEOUT_MS) {
    const payload = await vtFetchJson(
      `/analyses/${encodeURIComponent(analysisId)}`,
      { method: 'GET' },
      apiKey,
      'analysis status'
    );
    const data = (payload.data ?? {}) as Record<string, unknown>;
    const normalized = normalizeVtObjectReport(targetType, target, data);
    normalized.analysisId = analysisId;
    lastReport = normalized;

    if (normalized.status === 'completed' || normalized.status === 'failed') {
      return normalized;
    }

    await new Promise((resolve) => setTimeout(resolve, VT_POLL_INTERVAL_MS));
  }

  if (lastReport) {
    lastReport.status = 'pending';
    lastReport.riskClassification = 'UNKNOWN';
    return lastReport;
  }

  return {
    hasReport: false,
    targetType,
    target,
    analysisId,
    status: 'pending',
    stats: {
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      timeout: 0,
      totalEngines: 0,
    },
    riskClassification: 'UNKNOWN',
    lastAnalysisDate: null,
    reputation: null,
    categories: [],
    country: null,
    network: null,
    asn: null,
    asOwner: null,
    fileType: null,
    fileName: null,
    sha256: null,
    engineResults: [],
    technicalDetails: { analysisId, timedOut: true },
  };
}

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::1' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }
  const ipType = net.isIP(lower);
  if (ipType === 4) {
    const octets = lower.split('.').map(Number);
    if (octets[0] === 127 || octets[0] === 10 || octets[0] === 0) return true;
    if (octets[0] === 169 && octets[1] === 254) return true;
    if (octets[0] === 192 && octets[1] === 168) return true;
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
  }
  if (ipType === 6) {
    if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
      return true;
    }
  }
  return false;
}

function validatePublicUrl(rawUrl: unknown): string {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new ApiHttpError(400, 'INVALID_URL', 'Please provide a valid URL.');
  }
  const trimmed = rawUrl.trim();
  if (/\s/.test(trimmed)) {
    throw new ApiHttpError(400, 'INVALID_URL', 'URLs cannot contain spaces.');
  }
  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new ApiHttpError(
      400,
      'INVALID_URL',
      'Invalid URL syntax. Example: https://example.com'
    );
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new ApiHttpError(
      400,
      'INVALID_URL',
      'Only HTTP and HTTPS URLs are supported.'
    );
  }
  if (
    !parsed.hostname ||
    (!parsed.hostname.includes('.') && net.isIP(parsed.hostname) === 0)
  ) {
    throw new ApiHttpError(
      400,
      'INVALID_URL',
      'Please enter a valid public domain or IP-based URL.'
    );
  }
  if (isPrivateOrLoopbackHost(parsed.hostname)) {
    throw new ApiHttpError(
      400,
      'PRIVATE_URL',
      'Private, loopback, and local network URLs cannot be scanned by VirusTotal.'
    );
  }
  return parsed.toString();
}

function validateDomainName(rawDomain: unknown): string {
  if (typeof rawDomain !== 'string' || !rawDomain.trim()) {
    throw new ApiHttpError(400, 'INVALID_DOMAIN', 'Please enter a domain name.');
  }
  const cleaned = rawDomain.trim().toLowerCase().replace(/\.$/, '');
  if (net.isIP(cleaned) !== 0) {
    throw new ApiHttpError(
      400,
      'INVALID_DOMAIN',
      'Enter a domain name (e.g., example.com), not an IP address.'
    );
  }
  const domainRegex =
    /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  if (!domainRegex.test(cleaned)) {
    throw new ApiHttpError(
      400,
      'INVALID_DOMAIN',
      'Invalid domain format. Example: example.com'
    );
  }
  if (isPrivateOrLoopbackHost(cleaned)) {
    throw new ApiHttpError(
      400,
      'PRIVATE_DOMAIN',
      'Local or internal domain names do not have public VirusTotal reputation records.'
    );
  }
  return cleaned;
}

function validatePublicIp(rawIp: unknown): string {
  if (typeof rawIp !== 'string' || !rawIp.trim()) {
    throw new ApiHttpError(400, 'INVALID_IP', 'Please enter an IPv4 or IPv6 address.');
  }
  const cleaned = rawIp.trim();
  if (net.isIP(cleaned) === 0) {
    throw new ApiHttpError(
      400,
      'INVALID_IP',
      'Invalid IPv4 or IPv6 address format.'
    );
  }
  if (isPrivateOrLoopbackHost(cleaned)) {
    throw new ApiHttpError(
      400,
      'PRIVATE_IP',
      'Private, loopback, or link-local IP addresses do not have public VirusTotal threat intelligence.'
    );
  }
  return cleaned;
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

export async function createApp() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Health & safe capability status (never exposes actual secrets)
  app.get('/api/health/integrations', (_req: Request, res: Response) => {
    const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
    const geminiKey = process.env.GEMINI_API_KEY?.trim();
    res.json({
      virustotalConfigured: Boolean(vtKey && vtKey !== 'your_api_key_here'),
      geminiConfigured: Boolean(geminiKey && geminiKey !== 'MY_GEMINI_API_KEY'),
      maxFileUploadBytes: MAX_UPLOAD_BYTES,
      pollTimeoutMs: VT_POLL_TIMEOUT_MS,
    });
  });

  // 1. VirusTotal URL Report Lookup (existing report)
  app.post(
    '/api/virustotal/urls/lookup',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const normalizedUrl = validatePublicUrl(req.body?.url);
        const apiKey = getVtApiKey();
        const urlId = Buffer.from(normalizedUrl).toString('base64url');
        const payload = await vtFetchJson(
          `/urls/${encodeURIComponent(urlId)}`,
          { method: 'GET' },
          apiKey,
          'URL'
        );
        const data = (payload.data ?? {}) as Record<string, unknown>;
        const report = normalizeVtObjectReport('url', normalizedUrl, data);
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  // 2. VirusTotal Live URL Submit + Poll Analysis
  app.post(
    '/api/virustotal/urls/scan',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const normalizedUrl = validatePublicUrl(req.body?.url);
        const apiKey = getVtApiKey();

        const body = new URLSearchParams({ url: normalizedUrl });
        const submitPayload = await vtFetchJson(
          '/urls',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: body.toString(),
          },
          apiKey,
          'URL submission'
        );

        const analysisId = String(
          ((submitPayload.data ?? {}) as Record<string, unknown>).id ?? ''
        );
        if (!analysisId) {
          throw new ApiHttpError(
            502,
            'VT_MISSING_ANALYSIS_ID',
            'VirusTotal accepted the URL but did not return an analysis ID.'
          );
        }

        const report = await pollAnalysisReport(
          analysisId,
          'url',
          normalizedUrl,
          apiKey
        );
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  // 3. Check pending VirusTotal analysis by ID
  app.get(
    '/api/virustotal/analyses/:id',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const analysisId = String(req.params.id ?? '').trim();
        const targetType = req.query.targetType === 'file' ? 'file' : 'url';
        const target = String(req.query.target ?? analysisId);
        if (!analysisId || analysisId.length > 200) {
          throw new ApiHttpError(400, 'INVALID_ANALYSIS_ID', 'Invalid analysis ID.');
        }
        const apiKey = getVtApiKey();

        const payload = await vtFetchJson(
          `/analyses/${encodeURIComponent(analysisId)}`,
          { method: 'GET' },
          apiKey,
          'analysis status'
        );
        const data = (payload.data ?? {}) as Record<string, unknown>;
        const normalized = normalizeVtObjectReport(targetType, target, data);
        normalized.analysisId = analysisId;
        res.json(normalized);
      } catch (err) {
        next(err);
      }
    }
  );

  // 4. VirusTotal File Hash Lookup (GET /api/v3/files/{sha256})
  app.get(
    '/api/virustotal/files/:sha256',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const sha256 = String(req.params.sha256 ?? '').trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(sha256)) {
          throw new ApiHttpError(
            400,
            'INVALID_HASH',
            'Invalid SHA-256 hash. Expected 64 hexadecimal characters.'
          );
        }
        const apiKey = getVtApiKey();

        const payload = await vtFetchJson(
          `/files/${sha256}`,
          { method: 'GET' },
          apiKey,
          'file hash'
        );
        const data = (payload.data ?? {}) as Record<string, unknown>;
        const report = normalizeVtObjectReport('file', sha256, data);
        report.sha256 = report.sha256 || sha256;
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  // 5. VirusTotal File Upload with Consent (POST /api/v3/files, <= 32 MB)
  app.post(
    '/api/virustotal/files/upload',
    upload.single('file'),
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        if (req.body?.consent !== 'true') {
          throw new ApiHttpError(
            400,
            'CONSENT_REQUIRED',
            'Explicit user consent is required before uploading a file to VirusTotal.'
          );
        }
        if (!req.file) {
          throw new ApiHttpError(
            400,
            'MISSING_FILE',
            'Please attach a file to upload.'
          );
        }
        if (req.file.size === 0) {
          throw new ApiHttpError(
            400,
            'EMPTY_FILE',
            'Empty (0-byte) files cannot be analyzed by VirusTotal.'
          );
        }
        const apiKey = getVtApiKey();

        const form = new FormData();
        const fileBytes = new Uint8Array(req.file.buffer);
        const blob = new Blob([fileBytes], {
          type: req.file.mimetype || 'application/octet-stream',
        });
        form.append('file', blob, req.file.originalname || 'upload.bin');

        const submitPayload = await vtFetchJson(
          '/files',
          {
            method: 'POST',
            body: form,
          },
          apiKey,
          'file upload'
        );

        const analysisId = String(
          ((submitPayload.data ?? {}) as Record<string, unknown>).id ?? ''
        );
        if (!analysisId) {
          throw new ApiHttpError(
            502,
            'VT_MISSING_ANALYSIS_ID',
            'VirusTotal accepted the file upload but did not return an analysis ID.'
          );
        }

        const report = await pollAnalysisReport(
          analysisId,
          'file',
          req.file.originalname || 'Uploaded File',
          apiKey
        );
        report.fileName = report.fileName || req.file.originalname;
        report.fileType = report.fileType || req.file.mimetype || 'application/octet-stream';
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  // 6. VirusTotal Domain Reputation (GET /api/v3/domains/{domain})
  app.get(
    '/api/virustotal/domains/:domain',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const domain = validateDomainName(req.params.domain);
        const apiKey = getVtApiKey();
        const payload = await vtFetchJson(
          `/domains/${encodeURIComponent(domain)}`,
          { method: 'GET' },
          apiKey,
          'domain'
        );
        const data = (payload.data ?? {}) as Record<string, unknown>;
        const report = normalizeVtObjectReport('domain', domain, data);
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  // 7. VirusTotal IP Reputation (GET /api/v3/ip_addresses/{ip})
  app.get(
    '/api/virustotal/ip/:ip',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const ip = validatePublicIp(req.params.ip);
        const apiKey = getVtApiKey();
        const payload = await vtFetchJson(
          `/ip_addresses/${encodeURIComponent(ip)}`,
          { method: 'GET' },
          apiKey,
          'IP address'
        );
        const data = (payload.data ?? {}) as Record<string, unknown>;
        const report = normalizeVtObjectReport('ip', ip, data);
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  // 8. Gemini AI Explanation grounded strictly in real VirusTotal results
  app.post(
    '/api/ai/explain',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const report = req.body?.report as NormalizedVtReport | undefined;
        if (!report || typeof report !== 'object') {
          throw new ApiHttpError(
            400,
            'INVALID_REPORT',
            'A VirusTotal scan result is required for AI explanation.'
          );
        }

        const ai = getGeminiClient();

        // Trim engineResults to flagged engines + top sample so prompt stays focused and factual
        const flaggedEngines = (report.engineResults || [])
          .filter((e) => e.category === 'malicious' || e.category === 'suspicious')
          .slice(0, 15);

        const groundedPayload = {
          targetType: report.targetType,
          target: report.target,
          hasReport: report.hasReport,
          status: report.status,
          riskClassification: report.riskClassification,
          stats: report.stats,
          lastAnalysisDate: report.lastAnalysisDate,
          reputation: report.reputation,
          categories: report.categories,
          country: report.country,
          asn: report.asn,
          asOwner: report.asOwner,
          fileName: report.fileName,
          fileType: report.fileType,
          flaggedEngines,
        };

        const interaction = await ai.interactions.create({
          model: 'gemini-3.5-flash-lite',
          system_instruction:
            'You are ThreatLens AI Security Analyst. Explain ONLY the real VirusTotal scan report JSON provided by the user in clear, approachable language for non-technical users. Rules: (1) Never invent or fabricate detection counts, engine names, or threat intelligence. (2) If hasReport is false or status is pending/unknown, explicitly state that VirusTotal threat intelligence is currently unavailable or incomplete, and do NOT claim the target is safe. (3) If malicious and suspicious are 0 on a completed report, remind the user that zero detections do not guarantee absolute safety. (4) Organize concisely into: Summary, Key Findings, and Recommended Precautions.',
          input: `Explain this VirusTotal report:\n${JSON.stringify(groundedPayload, null, 2)}`,
          store: false,
        });

        res.json({
          explanation:
            interaction.output_text?.trim() ||
            'Unable to generate an explanation for this report.',
        });
      } catch (err: unknown) {
        if (err instanceof ApiHttpError) return next(err);
        next(
          new ApiHttpError(
            502,
            'GEMINI_ERROR',
            'Unable to generate Gemini AI explanation right now. Please verify GEMINI_API_KEY and try again.'
          )
        );
      }
    }
  );

  // 9. Gemini AI Message Threat Detector (optionally enriched with VT lookup for embedded URLs)
  app.post(
    '/api/ai/analyze-message',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const message = String(req.body?.message ?? '').trim();
        const channel = String(req.body?.channel ?? 'sms').toLowerCase();
        if (message.length < 10 || message.length > 8000) {
          throw new ApiHttpError(
            400,
            'INVALID_MESSAGE',
            'Message must be between 10 and 8,000 characters.'
          );
        }

        const ai = getGeminiClient();

        // Check if any public URLs appear in the message and VirusTotal is configured
        const urlMatches = message.match(/https?:\/\/[^\s]+/gi)?.slice(0, 2) ?? [];
        const vtUrlReports: NormalizedVtReport[] = [];
        const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();

        if (vtKey && vtKey !== 'your_api_key_here' && urlMatches.length > 0) {
          for (const rawUrl of urlMatches) {
            try {
              const validUrl = validatePublicUrl(rawUrl);
              const urlId = Buffer.from(validUrl).toString('base64url');
              const payload = await vtFetchJson(
                `/urls/${encodeURIComponent(urlId)}`,
                { method: 'GET' },
                vtKey,
                'embedded URL'
              );
              const data = (payload.data ?? {}) as Record<string, unknown>;
              vtUrlReports.push(normalizeVtObjectReport('url', validUrl, data));
            } catch {
              // Embedded URL may not have an existing VT report or VT rate limit reached; do not fabricate
            }
          }
        }

        const vtContext =
          vtUrlReports.length > 0
            ? `\n\nReal VirusTotal lookups for URLs found in the message:\n${JSON.stringify(
                vtUrlReports.map((r) => ({
                  url: r.target,
                  riskClassification: r.riskClassification,
                  stats: r.stats,
                }))
              )}`
            : '\n\nNo existing VirusTotal URL reports were returned for links in this message.';

        const interaction = await ai.interactions.create({
          model: 'gemini-3.5-flash-lite',
          system_instruction:
            'You are ThreatLens AI. Analyze the user-submitted SMS, email, WhatsApp, or social message for phishing, smishing, impersonation, urgency lures, and credential/payment traps. Only cite VirusTotal detections if explicitly present in the provided VirusTotal context; never invent VirusTotal data.',
          input: `Channel: ${channel}\nMessage:\n${message}${vtContext}`,
          store: false,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: {
              type: 'object',
              properties: {
                riskLevel: {
                  type: 'string',
                  description: 'One of: Low, Medium, High, Critical',
                },
                riskScore: {
                  type: 'integer',
                  description: '0 to 100 risk score',
                },
                suspiciousPhrases: {
                  type: 'array',
                  items: { type: 'string' },
                },
                indicators: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      label: { type: 'string' },
                      detail: { type: 'string' },
                      severity: {
                        type: 'string',
                        description: 'One of: info, warning, danger',
                      },
                    },
                    required: ['label', 'detail', 'severity'],
                  },
                },
                explanation: { type: 'string' },
                recommendedActions: {
                  type: 'array',
                  items: { type: 'string' },
                },
              },
              required: [
                'riskLevel',
                'riskScore',
                'suspiciousPhrases',
                'indicators',
                'explanation',
                'recommendedActions',
              ],
            },
          },
        });

        const parsed = JSON.parse(interaction.output_text?.trim() || '{}') as Record<
          string,
          unknown
        >;
        const allowedLevels = new Set(['Low', 'Medium', 'High', 'Critical']);
        const riskLevel = allowedLevels.has(String(parsed.riskLevel))
          ? String(parsed.riskLevel)
          : 'Medium';

        const normalizedIndicators = Array.isArray(parsed.indicators)
          ? parsed.indicators.map((item: unknown) => {
              const obj = (item ?? {}) as Record<string, unknown>;
              const rawSev = String(obj.severity ?? 'warning').toLowerCase();
              const severity: 'info' | 'warning' | 'danger' =
                rawSev === 'danger' ||
                rawSev === 'high' ||
                rawSev === 'critical'
                  ? 'danger'
                  : rawSev === 'info' || rawSev === 'low'
                  ? 'info'
                  : 'warning';
              return {
                label: String(obj.label ?? 'Indicator'),
                detail: String(obj.detail ?? ''),
                severity,
              };
            })
          : [];

        res.json({
          riskLevel,
          riskScore: Math.min(100, Math.max(0, Number(parsed.riskScore ?? 50))),
          channel,
          analysisMode: 'gemini-api',
          suspiciousPhrases: Array.isArray(parsed.suspiciousPhrases)
            ? parsed.suspiciousPhrases.map(String)
            : [],
          indicators: normalizedIndicators,
          explanation: String(parsed.explanation ?? ''),
          recommendedActions: Array.isArray(parsed.recommendedActions)
            ? parsed.recommendedActions.map(String)
            : [],
          vtUrlReports,
          checkedAt: new Date().toISOString(),
        });
      } catch (err: unknown) {
        if (err instanceof ApiHttpError) return next(err);
        next(
          new ApiHttpError(
            502,
            'GEMINI_ERROR',
            'Unable to complete Gemini AI message analysis. Verify GEMINI_API_KEY and try again.'
          )
        );
      }
    }
  );

  // 10. Gemini AI Security Assistant Chat
  app.post(
    '/api/ai/assistant',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const prompt = String(req.body?.prompt ?? '').trim();
        if (!prompt || prompt.length > 4000) {
          throw new ApiHttpError(
            400,
            'INVALID_PROMPT',
            'Please provide a cybersecurity question (up to 4,000 characters).'
          );
        }

        const ai = getGeminiClient();
        const interaction = await ai.interactions.create({
          model: 'gemini-3.5-flash-lite',
          system_instruction:
            'You are the ThreatLens AI Security Assistant. Answer cybersecurity questions clearly, accurately, and practically for everyday users. Never fabricate live scan results or claim to have scanned a URL/file unless provided with real scan data.',
          input: prompt,
          store: false,
        });

        res.json({
          reply:
            interaction.output_text?.trim() ||
            'No response generated. Please try asking again.',
          mode: 'gemini-api',
        });
      } catch (err: unknown) {
        if (err instanceof ApiHttpError) return next(err);
        next(
          new ApiHttpError(
            502,
            'GEMINI_ERROR',
            'Unable to reach Gemini AI Assistant. Check GEMINI_API_KEY in server configuration.'
          )
        );
      }
    }
  );

  // Vite dev middleware or static production serving
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Centralized error handler (never exposes raw API keys or stack traces)
  app.use(
    (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({
            error:
              'File exceeds VirusTotal’s 32 MB standard upload limit. Please select a smaller file or check its SHA-256 hash.',
            code: 'FILE_TOO_LARGE',
          });
          return;
        }
        res.status(400).json({
          error: 'File upload error. Please try selecting the file again.',
          code: 'UPLOAD_ERROR',
        });
        return;
      }

      if (err instanceof ApiHttpError) {
        res.status(err.status).json({
          error: err.message,
          code: err.code,
        });
        return;
      }

      res.status(500).json({
        error: 'An unexpected server error occurred while processing your request.',
        code: 'INTERNAL_ERROR',
      });
    }
  );

  return app;
}

const isMainModule =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMainModule) {
  void createApp().then((app) => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`ThreatLens server listening on http://0.0.0.0:${PORT}`);
    });
  });
}
