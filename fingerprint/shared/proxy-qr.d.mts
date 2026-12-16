export type ProxyQrFormat = "shadowrocket" | "standard";

export interface ProxyQrInput {
  kind: string;
  host: string;
  port: number;
  username?: string | null;
  password?: string | null;
  name?: string | null;
}

export type QrEcLevel = "L" | "M" | "Q" | "H";

export interface QrMatrix {
  version: number;
  size: number;
  modules: boolean[][];
}

export interface ProviderDef {
  id: "ippure" | "ping0" | "scamalytics" | "ipqs" | "trustip" | "browserleaks" | "spamhaus" | "whoer" | "skk";
  name: string;
  descZh: string;
  descEn: string;
  fallbackUrl: (ip?: string | null) => string;
}

export function flag(code: string | null | undefined): string;
export function countryPrefix(code: string | null | undefined): string;
export function normalizeQrProxyKind(kind: string | null | undefined): "socks5" | "http" | "https" | null;
export function isQrSupportedProxyKind(kind: string | null | undefined): boolean;
export function formatProxyHostPort(host: string, port: number): string | null;
export function buildProxyShareUri(proxy: ProxyQrInput, format?: ProxyQrFormat, remarkOverride?: string | null): string | null;
export function buildProxyPlainLine(proxy: ProxyQrInput): string | null;
export function encodeQrMatrix(text: string, ecLevel?: QrEcLevel): QrMatrix;
export function qrMatrixToSvgPath(matrix: QrMatrix, quietZone?: number): string;

export const PROVIDER_ORDER: ProviderDef[];
export function recommendationTone(rec?: "adopt" | "caution" | "reject" | string | null): "adopt" | "caution" | "reject";
export function deriveShortReason(rep: any, isZh?: boolean): string;
export function providerBadgeMeta(p: any, isZh?: boolean): { text: string; cls: "idle" | "adopt" | "caution" | "reject" };
