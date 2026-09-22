export interface RateLimitOptions {
  windowMs?: number;
  maxRequests?: number;
  keyGenerator?: (request: Request) => string;
  skipFailedRequests?: boolean;
  skipSuccessfulRequests?: boolean;
  message?: string;
  statusCode?: number;
  headers?: boolean;
  onLimitReached?: (request: Request, key: string) => void;
}

export interface RateLimitInfo {
  limit: number;
  current: number;
  remaining: number;
  resetTime: number;
}

interface WindowEntry {
  count: number;
  startTime: number;
}

const DEFAULT_OPTIONS: Required<RateLimitOptions> = {
  windowMs: 60000,
  maxRequests: 100,
  keyGenerator: defaultKeyGenerator,
  skipFailedRequests: false,
  skipSuccessfulRequests: false,
  message: 'Too many requests, please try again later.',
  statusCode: 429,
  headers: true,
  onLimitReached: () => {},
};

function defaultKeyGenerator(request: Request): string {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) {
    return forwarded.split(',')[0].trim();
  }
  return 'unknown';
}

export class SlidingWindowRateLimiter {
  private options: Required<RateLimitOptions>;
  private windows: Map<string, WindowEntry[]> = new Map();
  private cleanupInterval: Timer;

  constructor(options: RateLimitOptions = {}) {
    this.options = { ...DEFAULT_OPTIONS, ...options };
    
    this.cleanupInterval = setInterval(() => {
      this.cleanup();
    }, this.options.windowMs);
  }

  private cleanup(): void {
    const now = Date.now();
    const windowStart = now - this.options.windowMs;

    for (const [key, entries] of this.windows) {
      const validEntries = entries.filter((e) => e.startTime >= windowStart);
      
      if (validEntries.length === 0) {
        this.windows.delete(key);
      } else {
        this.windows.set(key, validEntries);
      }
    }
  }

  getInfo(key: string): RateLimitInfo {
    const now = Date.now();
    const windowStart = now - this.options.windowMs;
    
    const entries = this.windows.get(key) || [];
    const validEntries = entries.filter((e) => e.startTime >= windowStart);
    
    const current = validEntries.reduce((sum, e) => sum + e.count, 0);
    
    const oldestEntry = validEntries[0];
    const resetTime = oldestEntry
      ? oldestEntry.startTime + this.options.windowMs
      : now + this.options.windowMs;

    return {
      limit: this.options.maxRequests,
      current,
      remaining: Math.max(0, this.options.maxRequests - current),
      resetTime,
    };
  }

  increment(key: string): boolean {
    const now = Date.now();
    const windowStart = now - this.options.windowMs;
    
    let entries = this.windows.get(key) || [];
    entries = entries.filter((e) => e.startTime >= windowStart);
    
    const current = entries.reduce((sum, e) => sum + e.count, 0);
    
    if (current >= this.options.maxRequests) {
      this.windows.set(key, entries);
      return false;
    }
    
    const bucketSize = this.options.windowMs / 10;
    const bucketStart = Math.floor(now / bucketSize) * bucketSize;
    
    const lastEntry = entries[entries.length - 1];
    
    if (lastEntry && lastEntry.startTime === bucketStart) {
      lastEntry.count++;
    } else {
      entries.push({ count: 1, startTime: bucketStart });
    }
    
    this.windows.set(key, entries);
    return true;
  }

  reset(key: string): void {
    this.windows.delete(key);
  }

  destroy(): void {
    clearInterval(this.cleanupInterval);
    this.windows.clear();
  }

  createMiddleware() {
    return async (request: Request, next: () => Promise<Response>): Promise<Response> => {
      const key = this.options.keyGenerator(request);
      const info = this.getInfo(key);
      
      if (info.remaining <= 0) {
        this.options.onLimitReached(request, key);
        
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };
        
        if (this.options.headers) {
          headers['X-RateLimit-Limit'] = String(info.limit);
          headers['X-RateLimit-Remaining'] = '0';
          headers['X-RateLimit-Reset'] = String(Math.ceil(info.resetTime / 1000));
          headers['Retry-After'] = String(Math.ceil((info.resetTime - Date.now()) / 1000));
        }
        
        return new Response(
          JSON.stringify({
            statusCode: this.options.statusCode,
            message: this.options.message,
            error: 'Too Many Requests',
          }),
          {
            status: this.options.statusCode,
            headers,
          }
        );
      }
      
      const response = await next();
      
      const shouldCount =
        (!this.options.skipFailedRequests || response.ok) &&
        (!this.options.skipSuccessfulRequests || !response.ok);
      
      if (shouldCount) {
        this.increment(key);
      }
      
      const updatedInfo = this.getInfo(key);
      
      if (this.options.headers) {
        const newResponse = new Response(response.body, response);
        newResponse.headers.set('X-RateLimit-Limit', String(updatedInfo.limit));
        newResponse.headers.set('X-RateLimit-Remaining', String(updatedInfo.remaining));
        newResponse.headers.set('X-RateLimit-Reset', String(Math.ceil(updatedInfo.resetTime / 1000)));
        return newResponse;
      }
      
      return response;
    };
  }
}

export class TokenBucketRateLimiter {
  private options: Required<RateLimitOptions>;
  private buckets: Map<string, { tokens: number; lastRefill: number }> = new Map();

  constructor(options: RateLimitOptions = {}) {
    this.options = { ...DEFAULT_OPTIONS, ...options };
  }

  private refill(key: string): { tokens: number; lastRefill: number } {
    const now = Date.now();
    const bucket = this.buckets.get(key) || { tokens: this.options.maxRequests, lastRefill: now };
    
    const timePassed = now - bucket.lastRefill;
    const refillRate = this.options.maxRequests / this.options.windowMs;
    const tokensToAdd = timePassed * refillRate;
    
    bucket.tokens = Math.min(this.options.maxRequests, bucket.tokens + tokensToAdd);
    bucket.lastRefill = now;
    
    this.buckets.set(key, bucket);
    return bucket;
  }

  consume(key: string, tokens = 1): boolean {
    const bucket = this.refill(key);
    
    if (bucket.tokens >= tokens) {
      bucket.tokens -= tokens;
      return true;
    }
    
    return false;
  }

  getInfo(key: string): RateLimitInfo {
    const bucket = this.refill(key);
    
    return {
      limit: this.options.maxRequests,
      current: Math.floor(this.options.maxRequests - bucket.tokens),
      remaining: Math.floor(bucket.tokens),
      resetTime: bucket.lastRefill + this.options.windowMs,
    };
  }

  createMiddleware() {
    return async (request: Request, next: () => Promise<Response>): Promise<Response> => {
      const key = this.options.keyGenerator(request);
      
      if (!this.consume(key)) {
        this.options.onLimitReached(request, key);
        const info = this.getInfo(key);
        
        return new Response(
          JSON.stringify({
            statusCode: this.options.statusCode,
            message: this.options.message,
          }),
          {
            status: this.options.statusCode,
            headers: {
              'Content-Type': 'application/json',
              'X-RateLimit-Limit': String(info.limit),
              'X-RateLimit-Remaining': '0',
              'Retry-After': String(Math.ceil(this.options.windowMs / 1000)),
            },
          }
        );
      }
      
      return next();
    };
  }
}

export function rateLimit(options?: RateLimitOptions): SlidingWindowRateLimiter {
  return new SlidingWindowRateLimiter(options);
}

export function tokenBucket(options?: RateLimitOptions): TokenBucketRateLimiter {
  return new TokenBucketRateLimiter(options);
}
