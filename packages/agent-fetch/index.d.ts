export declare const AGENT_FETCH_VERSION: string;
export declare const AGENT_REGISTER_SIGNING_DOMAIN: string;

export interface AirightxSpendGuardOptions {
  maxSingleTxMinor?: bigint | number | string;
  maxDaily24hMinor?: bigint | number | string;
  allowedHosts?: readonly string[];
  allowedCurrencies?: readonly string[];
}

export interface CreateAirightxFetchOptions {
  fetchImpl?: typeof globalThis.fetch;
  exchangeBaseUrl?: string;
  agentId?: string;
  tenantId?: string;
  defaultCallCount?: number;
  defaultTerritory?: string;
  allowInsecureHttp?: boolean;
  spendGuard?: AirightxSpendGuardOptions;
}

export interface AirightxFetchFunction {
  (input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  getStats(): { cachedResources: number; spendEvents24h: number };
  clearCache(): void;
}

export declare class AirightxSpendGuardError extends Error {
  readonly code: string;
  readonly details: Record<string, unknown>;
}

export declare function createAirightxFetch(options?: CreateAirightxFetchOptions): AirightxFetchFunction;

export declare function registerAgentIdentity(options: {
  baseUrl?: string;
  agentId: string;
  framework?: string;
  capabilities?: string[];
  fetchImpl?: typeof globalThis.fetch;
  allowInsecureHttp?: boolean;
}): Promise<{
  agentId: string;
  publicKeyJwk: { kty: "OKP"; crv: "Ed25519"; x: string };
  publicKeySha256: string;
  privateKey: CryptoKey;
  scorecardUrl: string;
  registration: Record<string, unknown>;
}>;

export declare function getAgentScorecard(options?: {
  baseUrl?: string;
  agentId?: string | null;
  fetchImpl?: typeof globalThis.fetch;
  allowInsecureHttp?: boolean;
}): Promise<{ status: number; ok: boolean; body: Record<string, unknown> }>;
