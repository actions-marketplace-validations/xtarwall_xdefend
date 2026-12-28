// Types for "@xtarwall/xdefend/front/aws-lambda" (front/aws-lambda/index.js). Event and result shapes are AWS's own
// (API Gateway REST payload 1.0, HTTP API / function URL payload 2.0, ALB, CloudFront viewer-request): typed loosely
// here so any version of @types/aws-lambda fits.
export type LambdaEventKind = "v1" | "v2" | "alb";

export interface FrontBodyOptions {
  inspectBody?: boolean;
  maxBody?: number;
  uninspectable?: "refuse" | "pass";
  oversizeBody?: "refuse" | "pass-binary" | "pass";
}

export interface LambdaGuardOptions extends FrontBodyOptions {
  guard?: unknown;
  mode?: "observe" | "block";
  disable?: string[];
  guardOptions?: object;
  log?: false | ((rec: object) => void);
  env?: Record<string, string | undefined>;
}

export interface OriginForwarderOptions extends LambdaGuardOptions {
  upstream?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  preserveHost?: boolean;
}

/** which event shape this is: "v1" (REST API), "v2" (HTTP API / function URL), "alb", or null */
export function eventKind(event: unknown): LambdaEventKind | null;
/** what the guard reads from an API Gateway / HTTP API / ALB event, or null for another event */
export function eventInfo(event: unknown, opts?: { inspectBody?: boolean; maxBody?: number }): any;
/** a guard answer in the event's own response shape */
export function toLambdaResponse(kind: LambdaEventKind, event: unknown, r: { status: number; text: string; headers?: Record<string, string> }): any;
/** wrap a Node.js Lambda handler; a match in block mode is answered in the event's response shape and the handler never runs */
export function withXDefend<E = any, C = any, R = any>(handler: (event: E, context: C) => R | Promise<R>, opts?: LambdaGuardOptions): (event: E, context: C) => Promise<R | any>;
/** a Lambda that guards, then forwards what passes to one origin (THIS FORWARDS TRAFFIC) */
export function createOriginForwarder(opts?: OriginForwarderOptions): (event: any) => Promise<any>;
/** the origin URL check the forwarder uses (throws on a bad value) */
export function parseUpstream(v: string | undefined): { href: string };
/** a CloudFront viewer-request handler (Lambda@Edge): returns the request or a 403 response; options in code */
export function createEdgeHandler(opts?: LambdaGuardOptions): (event: any) => Promise<any>;
