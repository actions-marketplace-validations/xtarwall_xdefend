// @xtarwall/xdefend-console/exporters: opt-in network exporters (OTLP logs over HTTP, syslog RFC 5424 over TLS, AWS Security
// Hub, Google Security Command Center, Microsoft Sentinel).
export interface ExporterStats { queued: number; sent: number; dropped: number; failed: number }
export interface ExporterFormatters {
  /** one-line text of an event (e.g. describeFeedEvent from @xtarwall/xdefend) */
  describe?: (ev: any) => string;
  /** "critical" | "high" | "medium" | "low" | "info" (e.g. feedSeverity) */
  severity?: (ev: any) => string;
  /** flat fields of an event (e.g. toSiemEvent); default: an allow-list, never bodies, headers or secrets */
  fields?: (ev: any) => Record<string, string | number | boolean | null>;
}
export interface ExporterQueueOptions extends ExporterFormatters {
  /** queued events before new ones are dropped (1-100000, default 1000) */
  maxQueue?: number;
  /** events per send (1-1000, default 100) */
  batchSize?: number;
  /** wait before a partial batch is sent, ms (10-60000, default 1000) */
  flushMs?: number;
  /** per send, ms (100-60000, default 5000) */
  timeoutMs?: number;
  /** told about drops and failed sends (host only, never a header, token or event) */
  onError?: (e: Error) => void;
}
export interface Exporter {
  readonly kind: "otlp" | "syslog" | "securityhub" | "googlescc" | "sentinel";
  /** queue one guard event; false = dropped. Never throws, never waits. */
  push(ev: unknown): boolean;
  flush(): Promise<void>;
  /** stop taking events and send what is queued */
  close(): Promise<void>;
  readonly stats: ExporterStats;
}
export declare function createOtlpLogExporter(opts: ExporterQueueOptions & {
  /** the full OTLP/HTTP logs URL, https:// (plain http only for localhost, 127.0.0.1 or [::1]) */
  endpoint: string;
  headers?: Record<string, string>;
  serviceName?: string;
  fetch?: typeof fetch;
}): Exporter;
export declare function createSyslogExporter(opts: ExporterQueueOptions & {
  host: string;
  /** default 6514 (TLS) */
  port?: number;
  /** false = plain TCP, only for localhost, 127.0.0.1 or ::1 */
  tls?: boolean;
  /** a private CA; the certificate is always verified */
  ca?: string | Buffer | Array<string | Buffer>;
  servername?: string;
  /** 0-23, default 13 (log audit) */
  facility?: number;
  appName?: string;
  hostname?: string;
}): Exporter;
export declare function formatSyslog(record: { ts: number; sev: string; msg: string; fields: Record<string, unknown> }, opts?: { facility?: number; appName?: string; hostname?: string; procId?: string; sdId?: string }): string;
export interface AwsCredentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }
/** AWS Signature Version 4 (header form). Pure: no network; `date` defaults to now. */
export declare function signV4(p: { method: string; url: string; headers?: Record<string, string>; body?: string | Uint8Array; region: string; service: string;
  accessKeyId: string; secretAccessKey: string; sessionToken?: string; date?: Date }): { headers: Record<string, string>; canonicalRequest: string; stringToSign: string; signature: string };
/** AWS Security Hub BatchImportFindings (ASFF), SigV4-signed; at most 100 findings per request. */
export declare function createSecurityHubExporter(opts: ExporterQueueOptions & {
  region: string;
  /** 12-digit account id */
  accountId: string;
  /** only from you; never read from the environment */
  credentials: AwsCredentials | (() => AwsCredentials | Promise<AwsCredentials>);
  /** default https://securityhub.<region>.amazonaws.com */
  endpoint?: string;
  /** default arn:<partition>:securityhub:<region>:<account>:product/<account>/default */
  productArn?: string;
  resourceId?: string;
  resourceType?: string;
  partition?: "aws" | "aws-cn" | "aws-us-gov" | string;
  serviceName?: string;
}): Exporter;
/** Google Security Command Center findings (API v2), OAuth 2.0 service-account JWT bearer flow (RS256). */
export declare function createGoogleSccExporter(opts: ExporterQueueOptions & {
  /** organizations/<org>/sources/<source> */
  source: string;
  /** the service-account key JSON itself (object or text); never a file path. Its token_uri is ignored. */
  serviceAccount: { client_email: string; private_key: string; private_key_id?: string } | string;
  /** default "global" */
  location?: string;
  /** default https://securitycenter.googleapis.com */
  endpoint?: string;
  /** default https://oauth2.googleapis.com/token */
  tokenUrl?: string;
  resourceName?: string;
  serviceName?: string;
}): Exporter;
/** Microsoft Sentinel through the Azure Monitor Logs Ingestion API (DCR), OAuth 2.0 client credentials. */
export declare function createSentinelExporter(opts: ExporterQueueOptions & {
  /** the data collection endpoint (or the DCR's logs ingestion endpoint), https:// */
  endpoint: string;
  /** dcr-<32 hex> */
  dcrImmutableId: string;
  /** Custom-<name> or Microsoft-<name> */
  streamName: string;
  tenantId: string;
  clientId: string;
  /** only from you; never read from the environment */
  clientSecret: string;
  /** default https://login.microsoftonline.com */
  authority?: string;
  /** default https://monitor.azure.com//.default */
  scope?: string;
}): Exporter;
