export interface ApiKeyOptions {
  prefix?: string;
  length?: number;
  charset?: string;
  expiresIn?: number;
  hashAlgorithm?: string;
}

export interface ApiKeyMetadata {
  id: string;
  name: string;
  prefix: string;
  hash: string;
  createdAt: Date;
  expiresAt?: Date;
  lastUsedAt?: Date;
  scopes?: string[];
  metadata?: Record<string, unknown>;
}

export interface ApiKeyValidation {
  valid: boolean;
  key?: ApiKeyMetadata;
  error?: string;
}

const DEFAULT_OPTIONS: Required<ApiKeyOptions> = {
  prefix: 'bg_',
  length: 32,
  charset: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
  expiresIn: 0,
  hashAlgorithm: 'SHA-256',
};

function generateRandomString(length: number, charset: string): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  
  let result = '';
  for (let i = 0; i < length; i++) {
    result += charset[bytes[i] % charset.length];
  }
  return result;
}

async function hashKey(key: string, algorithm: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(key);
  const hashBuffer = await crypto.subtle.digest(algorithm, data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

export class ApiKeyManager {
  private options: Required<ApiKeyOptions>;
  private keys: Map<string, ApiKeyMetadata> = new Map();
  private rotationCallbacks: Array<(oldKey: ApiKeyMetadata, newKey: ApiKeyMetadata) => void> = [];

  constructor(options: ApiKeyOptions = {}) {
    this.options = { ...DEFAULT_OPTIONS, ...options };
  }

  async generate(name: string, metadata?: Partial<ApiKeyMetadata>): Promise<{ key: string; metadata: ApiKeyMetadata }> {
    const rawKey = generateRandomString(this.options.length, this.options.charset);
    const fullKey = `${this.options.prefix}${rawKey}`;
    const hash = await hashKey(fullKey, this.options.hashAlgorithm);
    
    const keyMetadata: ApiKeyMetadata = {
      id: crypto.randomUUID(),
      name,
      prefix: this.options.prefix,
      hash,
      createdAt: new Date(),
      expiresAt: this.options.expiresIn > 0 
        ? new Date(Date.now() + this.options.expiresIn) 
        : undefined,
      scopes: metadata?.scopes,
      metadata: metadata?.metadata,
    };

    this.keys.set(hash, keyMetadata);

    return { key: fullKey, metadata: keyMetadata };
  }

  async validate(key: string): Promise<ApiKeyValidation> {
    if (!key.startsWith(this.options.prefix)) {
      return { valid: false, error: 'Invalid key prefix' };
    }

    const hash = await hashKey(key, this.options.hashAlgorithm);
    const metadata = this.keys.get(hash);

    if (!metadata) {
      return { valid: false, error: 'Key not found' };
    }

    if (metadata.expiresAt && metadata.expiresAt < new Date()) {
      return { valid: false, error: 'Key expired', key: metadata };
    }

    metadata.lastUsedAt = new Date();

    return { valid: true, key: metadata };
  }

  async rotate(oldKeyHash: string, name?: string): Promise<{ key: string; metadata: ApiKeyMetadata } | null> {
    const oldMetadata = this.keys.get(oldKeyHash);
    
    if (!oldMetadata) {
      return null;
    }

    const { key: newKey, metadata: newMetadata } = await this.generate(
      name || oldMetadata.name,
      {
        scopes: oldMetadata.scopes,
        metadata: oldMetadata.metadata,
      }
    );

    this.keys.delete(oldKeyHash);

    for (const callback of this.rotationCallbacks) {
      callback(oldMetadata, newMetadata);
    }

    return { key: newKey, metadata: newMetadata };
  }

  revoke(hash: string): boolean {
    return this.keys.delete(hash);
  }

  list(): ApiKeyMetadata[] {
    return Array.from(this.keys.values());
  }

  get(hash: string): ApiKeyMetadata | undefined {
    return this.keys.get(hash);
  }

  onRotation(callback: (oldKey: ApiKeyMetadata, newKey: ApiKeyMetadata) => void): void {
    this.rotationCallbacks.push(callback);
  }

  createMiddleware(headerName = 'x-api-key') {
    return async (request: Request, next: () => Promise<Response>): Promise<Response> => {
      const apiKey = request.headers.get(headerName);

      if (!apiKey) {
        return new Response(
          JSON.stringify({
            statusCode: 401,
            message: 'API key required',
            error: 'Unauthorized',
          }),
          {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          }
        );
      }

      const validation = await this.validate(apiKey);

      if (!validation.valid) {
        return new Response(
          JSON.stringify({
            statusCode: 401,
            message: validation.error || 'Invalid API key',
            error: 'Unauthorized',
          }),
          {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          }
        );
      }

      return next();
    };
  }
}

export class ApiKeyRotationScheduler {
  private manager: ApiKeyManager;
  private schedules: Map<string, Timer> = new Map();

  constructor(manager: ApiKeyManager) {
    this.manager = manager;
  }

  schedule(keyHash: string, intervalMs: number, name?: string): void {
    this.cancel(keyHash);

    const timer = setInterval(async () => {
      const result = await this.manager.rotate(keyHash, name);
      
      if (result) {
        this.schedules.delete(keyHash);
        this.schedule(result.metadata.hash, intervalMs, name);
      }
    }, intervalMs);

    this.schedules.set(keyHash, timer);
  }

  cancel(keyHash: string): void {
    const timer = this.schedules.get(keyHash);
    if (timer) {
      clearInterval(timer);
      this.schedules.delete(keyHash);
    }
  }

  cancelAll(): void {
    for (const timer of this.schedules.values()) {
      clearInterval(timer);
    }
    this.schedules.clear();
  }
}

export function createApiKeyManager(options?: ApiKeyOptions): ApiKeyManager {
  return new ApiKeyManager(options);
}
