// @xtarwall/xdefend-console/exporters: opt-in network exporters (OTLP logs over HTTP, syslog RFC 5424 over TLS).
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
  readonly kind: "otlp" | "syslog";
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
