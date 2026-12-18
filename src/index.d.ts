export type EidasLevel = "legacy" | "baseline" | "t-level" | "lt-level" | "lta-level";

export type ProviderType = "pem" | "p12" | "softhsm" | "aws-kms" | "cloud-kms" | "azure-kv";

export interface PdfSignerOptions {
  eidasLevel?: EidasLevel;
  includeTimestamp?: boolean;
  tsaUrl?: string;
  tsaUsername?: string;
  tsaPassword?: string;
  verifyChain?: boolean;
  trustedCerts?: unknown[];
  trustedTsaCerts?: unknown[];
  signaturePlaceholderSize?: number;
  logger?: unknown;
  [key: string]: unknown;
}

export interface SignatureMetadata {
  reason?: string;
  location?: string;
  contactInfo?: string;
  name?: string;
  fieldName?: string;
  page?: number;
  rect?: [number, number, number, number];
  appearance?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface VerificationResult {
  valid: boolean;
  reason?: string;
  signerInfo?: Record<string, unknown>;
  fieldName?: string;
  eidasCompliance?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface SigningProvider {
  config: Record<string, unknown>;
  initialized: boolean;
  isQSCD: boolean;
  initialize(): Promise<void>;
  sign(dataToSign: Buffer, algorithm?: string): Promise<Buffer>;
  getCertificateChain(): Promise<string[]>;
}

export interface KmsDriver {
  createClient(config: Record<string, unknown>): Promise<unknown>;
  [key: string]: unknown;
}

export class PdfSigner {
  options: Record<string, unknown>;

  constructor(options?: PdfSignerOptions, deps?: Record<string, unknown>);
  sign(pdfBuffer: Buffer, provider: SigningProvider, metadata?: SignatureMetadata): Promise<Buffer>;
  addDocumentTimestamp(pdfBuffer: Buffer): Promise<Buffer>;
  verify(pdfBuffer: Buffer): Promise<VerificationResult>;
  verifyAll(pdfBuffer: Buffer): Promise<VerificationResult[]>;
}

export class P12Provider implements SigningProvider {
  config: Record<string, unknown>;
  initialized: boolean;
  isQSCD: boolean;
  constructor(config?: {
    p12Path?: string;
    p12Buffer?: Buffer | Uint8Array;
    password?: string;
    [key: string]: unknown;
  });
  initialize(): Promise<void>;
  sign(dataToSign: Buffer, algorithm?: string): Promise<Buffer>;
  getCertificateChain(): Promise<string[]>;
}

export class PemProvider implements SigningProvider {
  config: Record<string, unknown>;
  initialized: boolean;
  isQSCD: boolean;
  constructor(config?: {
    certPath?: string;
    certPem?: string;
    keyPath?: string;
    keyPem?: string;
    keyPassphrase?: string;
    chainPath?: string;
    chainPem?: string;
    [key: string]: unknown;
  });
  initialize(): Promise<void>;
  sign(dataToSign: Buffer, algorithm?: string): Promise<Buffer>;
  getCertificateChain(): Promise<string[]>;
}

export class SoftHSMProvider implements SigningProvider {
  config: Record<string, unknown>;
  initialized: boolean;
  isQSCD: boolean;
  constructor(config?: Record<string, unknown>);
  initialize(): Promise<void>;
  sign(dataToSign: Buffer, algorithm?: string): Promise<Buffer>;
  getCertificateChain(): Promise<string[]>;
}

export class KMSProvider implements SigningProvider {
  config: Record<string, unknown>;
  initialized: boolean;
  isQSCD: boolean;
  driver: KmsDriver;
  constructor(config: { driver: KmsDriver; certificatePem: string; [key: string]: unknown });
  initialize(): Promise<void>;
  sign(dataToSign: Buffer, algorithm?: string): Promise<Buffer>;
  getCertificateChain(): Promise<string[]>;
}

export function createProvider(
  type: ProviderType,
  config?: Record<string, unknown>,
): Promise<SigningProvider>;

export const awsDriver: KmsDriver;
export const cloudKMSDriver: KmsDriver;
export const azureKeyVaultDriver: KmsDriver;

export class TimestampProvider {
  config: Record<string, unknown>;
  constructor(config?: {
    url?: string;
    username?: string;
    password?: string;
    allowInsecureAuth?: boolean;
    allowPrivateNetwork?: boolean;
    timeout?: number;
    logger?: unknown;
  });
  getTimestamp(
    data: Buffer,
    algorithm?: string,
    options?: { verifySignature?: boolean; trustedCerts?: unknown[] },
  ): Promise<Buffer>;
}

export const EIDAS_LEVELS: {
  readonly LEGACY: "legacy";
  readonly BASELINE: "baseline";
  readonly T: "t-level";
  readonly LT: "lt-level";
  readonly LTA: "lta-level";
};

export const PADES_SUBFILTERS: {
  readonly BASIC: "ETSI.CAdES.detached";
};

export function getPAdESSubFilter(level?: EidasLevel): string;
