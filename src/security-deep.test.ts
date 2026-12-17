import { BadRequestException, HttpException } from '@galaxy-stack/orbit-core';
import { describe, test, expect } from 'bun:test';
import {
  ApiKeyManager,
  ApiKeyRotationScheduler,
  createApiKeyManager,
} from './api-key';
import {
  SlidingWindowRateLimiter,
  TokenBucketRateLimiter,
  rateLimit,
  tokenBucket,
} from './rate-limiter';
import {
  escapeHtml,
  unescapeHtml,
  stripHtml,
  sanitizeHtml,
  detectSqlInjection,
  detectXss,
  sanitizeString,
  sanitizeObject,
  SanitizationPipe,
  XssPipe,
  SqlInjectionPipe,
} from './sanitizer';
import { HelmetMiddleware } from './middleware/helmet.middleware';
import { CsrfMiddleware, CsrfException } from './middleware/csrf.middleware';
import { CryptoUtils } from './utils/crypto.utils';
import { SecurityModule, SECURITY_MODULE_OPTIONS, HELMET_MIDDLEWARE, CSRF_MIDDLEWARE, CRYPTO_UTILS } from './security.module';

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('ApiKeyManager', () => {
  test('generate produces prefixed keys with hash metadata and validates them', async () => {
    const manager = new ApiKeyManager({ prefix: 'sk_', length: 16, expiresIn: 60_000 });
    const { key, metadata } = await manager.generate('ci-key', { scopes: ['read'], metadata: { owner: 'qa' } });
    expect(key.startsWith('sk_')).toBe(true);
    expect(key).toHaveLength(19);
    expect(metadata.name).toBe('ci-key');
    expect(metadata.prefix).toBe('sk_');
    expect(metadata.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(metadata.scopes).toEqual(['read']);
    expect(metadata.metadata).toEqual({ owner: 'qa' });
    expect(metadata.expiresAt).toBeInstanceOf(Date);

    const validation = await manager.validate(key);
    expect(validation.valid).toBe(true);
    expect(validation.key?.hash).toBe(metadata.hash);
    expect(validation.key?.lastUsedAt).toBeInstanceOf(Date);
  });

  test('validate rejects bad prefix, unknown keys, and expired keys', async () => {
    const manager = new ApiKeyManager({ prefix: 'pk_' });
    const { key, metadata } = await manager.generate('expired');
    // No expiry is set when expiresIn is not positive.
    expect(metadata.expiresAt).toBeUndefined();
    expect((await manager.validate('other_' + key)).error).toBe('Invalid key prefix');
    expect((await manager.validate('pk_' + 'x'.repeat(32))).error).toBe('Key not found');

    // Simulate a key that has passed its expiry instant.
    metadata.expiresAt = new Date(Date.now() - 1000);
    const expired = await manager.validate(key);
    expect(expired.valid).toBe(false);
    expect(expired.error).toBe('Key expired');
    expect(expired.key?.hash).toBe(metadata.hash);
  });

  test('rotate replaces the old key, invokes callbacks, and returns null for unknown hashes', async () => {
    const manager = new ApiKeyManager({ expiresIn: 0 });
    const { key, metadata } = await manager.generate('rotate-me', { scopes: ['admin'] });
    const events: any[] = [];
    manager.onRotation((oldKey, newKey) => events.push({ oldKey, newKey }));

    expect(await manager.rotate('missing-hash')).toBeNull();

    const rotated = await manager.rotate(metadata.hash, 'renamed');
    expect(rotated).not.toBeNull();
    expect(rotated!.key).not.toBe(key);
    expect(rotated!.metadata.name).toBe('renamed');
    expect(rotated!.metadata.scopes).toEqual(['admin']);
    expect(events).toHaveLength(1);
    expect(events[0].oldKey.hash).toBe(metadata.hash);
    expect(events[0].newKey.hash).toBe(rotated!.metadata.hash);

    expect((await manager.validate(key)).valid).toBe(false);
    expect((await manager.validate(rotated!.key)).valid).toBe(true);
    expect(manager.get(metadata.hash)).toBeUndefined();
    expect(manager.get(rotated!.metadata.hash)?.name).toBe('renamed');
  });

  test('rotate keeps original name when none provided and list/revoke work', async () => {
    const manager = new ApiKeyManager({ expiresIn: 0 });
    const { metadata } = await manager.generate('original');
    const rotated = await manager.rotate(metadata.hash);
    expect(rotated!.metadata.name).toBe('original');
    expect(manager.list()).toHaveLength(1);
    expect(manager.revoke(rotated!.metadata.hash)).toBe(true);
    expect(manager.revoke('nope')).toBe(false);
    expect(manager.list()).toHaveLength(0);
  });

  test('createMiddleware enforces header presence and validity', async () => {
    const manager = createApiKeyManager();
    const { key } = await manager.generate('mw');
    const middleware = manager.createMiddleware('x-custom-key');
    let passed = false;

    const missing = await middleware(new Request('http://localhost'), async () => {
      passed = true;
      return new Response('ok');
    });
    expect(missing.status).toBe(401);
    expect((await missing.json()).message).toBe('API key required');
    expect(passed).toBe(false);

    const invalid = await middleware(
      new Request('http://localhost', { headers: { 'x-custom-key': 'bg_invalid' } }),
      async () => new Response('ok')
    );
    expect(invalid.status).toBe(401);
    expect((await invalid.json()).message).toBe('Key not found');

    const valid = await middleware(
      new Request('http://localhost', { headers: { 'x-custom-key': key } }),
      async () => {
        passed = true;
        return new Response('ok');
      }
    );
    expect(valid.status).toBe(200);
    expect(passed).toBe(true);
  });

  test('ApiKeyRotationScheduler rotates keys on interval and can cancel', async () => {
    const manager = new ApiKeyManager({ expiresIn: 0 });
    const { metadata } = await manager.generate('scheduled');
    const scheduler = new ApiKeyRotationScheduler(manager);
    scheduler.schedule(metadata.hash, 20, 'renewed');
    await wait(55);
    scheduler.cancelAll();
    // A rotation should have occurred; the original hash is gone and a renamed key exists.
    expect(manager.get(metadata.hash)).toBeUndefined();
    expect(manager.list().some((k) => k.name === 'renewed')).toBe(true);

    const second = await manager.generate('cancelled');
    scheduler.schedule(second.metadata.hash, 10_000);
    scheduler.cancel(second.metadata.hash);
    scheduler.cancel('missing');
    scheduler.cancelAll();
    expect(manager.get(second.metadata.hash)?.name).toBe('cancelled');
  });
});

describe('SlidingWindowRateLimiter', () => {
  test('increment allows up to maxRequests and blocks after', () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 1000, maxRequests: 3 });
    try {
      expect(limiter.increment('k')).toBe(true);
      expect(limiter.increment('k')).toBe(true);
      expect(limiter.increment('k')).toBe(true);
      expect(limiter.increment('k')).toBe(false);
      const info = limiter.getInfo('k');
      expect(info).toMatchObject({ limit: 3, current: 3, remaining: 0 });
      expect(info.resetTime).toBeGreaterThan(Date.now());
      limiter.reset('k');
      expect(limiter.getInfo('k').current).toBe(0);
      expect(limiter.increment('k')).toBe(true);
    } finally {
      limiter.destroy();
    }
  });

  test('middleware sets rate limit headers and returns 429 when exhausted', async () => {
    const onLimitReached: string[] = [];
    const limiter = new SlidingWindowRateLimiter({
      windowMs: 60_000,
      maxRequests: 1,
      keyGenerator: (req) => req.headers.get('x-forwarded-for')?.split(',')[0].trim() || 'unknown',
      onLimitReached: (_req, key) => onLimitReached.push(key),
    });
    const middleware = limiter.createMiddleware();
    try {
      const first = await middleware(
        new Request('http://localhost', { headers: { 'x-forwarded-for': '1.2.3.4, 5.6.7.8' } }),
        async () => new Response('ok', { status: 200 })
      );
      expect(first.status).toBe(200);
      expect(first.headers.get('X-RateLimit-Limit')).toBe('1');
      expect(first.headers.get('X-RateLimit-Remaining')).toBe('0');

      const second = await middleware(
        new Request('http://localhost', { headers: { 'x-forwarded-for': '1.2.3.4' } }),
        async () => new Response('ok')
      );
      expect(second.status).toBe(429);
      expect(second.headers.get('Retry-After')).toBeTruthy();
      expect(second.headers.get('X-RateLimit-Remaining')).toBe('0');
      const body = await second.json();
      expect(body.error).toBe('Too Many Requests');
      expect(onLimitReached).toEqual(['1.2.3.4']);
    } finally {
      limiter.destroy();
    }
  });

  test('headers: false skips headers and skip options control counting', async () => {
    const noHeaders = new SlidingWindowRateLimiter({ windowMs: 60_000, maxRequests: 1, headers: false });
    const mw1 = noHeaders.createMiddleware();
    try {
      const r1 = await mw1(new Request('http://localhost'), async () => new Response('ok'));
      expect(r1.headers.get('X-RateLimit-Limit')).toBeNull();
      const r2 = await mw1(new Request('http://localhost'), async () => new Response('ok'));
      expect(r2.status).toBe(429);
      expect(r2.headers.get('X-RateLimit-Limit')).toBeNull();
    } finally {
      noHeaders.destroy();
    }

    const skipFailed = new SlidingWindowRateLimiter({
      windowMs: 60_000,
      maxRequests: 1,
      skipFailedRequests: true,
    });
    const mw2 = skipFailed.createMiddleware();
    try {
      await mw2(new Request('http://localhost'), async () => new Response('bad', { status: 500 }));
      const ok = await mw2(new Request('http://localhost'), async () => new Response('ok'));
      expect(ok.status).toBe(200);
      const blocked = await mw2(new Request('http://localhost'), async () => new Response('ok'));
      expect(blocked.status).toBe(429);
    } finally {
      skipFailed.destroy();
    }

    const skipSuccessful = new SlidingWindowRateLimiter({
      windowMs: 60_000,
      maxRequests: 1,
      skipSuccessfulRequests: true,
    });
    const mw3 = skipSuccessful.createMiddleware();
    try {
      await mw3(new Request('http://localhost'), async () => new Response('ok', { status: 200 }));
      const failed = await mw3(new Request('http://localhost'), async () => new Response('bad', { status: 500 }));
      expect(failed.status).toBe(500);
      const blocked = await mw3(new Request('http://localhost'), async () => new Response('bad', { status: 500 }));
      expect(blocked.status).toBe(429);
    } finally {
      skipSuccessful.destroy();
    }
  });

  test('custom window/status/message and interval cleanup', async () => {
    const limiter = rateLimit({
      windowMs: 15,
      maxRequests: 1,
      statusCode: 503,
      message: 'slow down',
    });
    try {
      limiter.increment('old');
      await wait(40);
      // Cleanup interval (windowMs) removes stale windows.
      const mw = limiter.createMiddleware();
      const res = await mw(new Request('http://localhost'), async () => new Response('ok'));
      expect(res.status).toBe(200);
      const blocked = await mw(new Request('http://localhost'), async () => new Response('ok'));
      expect(blocked.status).toBe(503);
      expect((await blocked.json()).message).toBe('slow down');
    } finally {
      limiter.destroy();
    }
  });
});

describe('TokenBucketRateLimiter', () => {
  test('consume deducts tokens, refills over time, and reports info', async () => {
    // Very long window keeps the refill rate negligible during assertions so
    // elapsed wall-clock ms cannot make the exact counts flaky.
    const limiter = new TokenBucketRateLimiter({ windowMs: 1_000_000, maxRequests: 20 });
    expect(limiter.consume('k', 5)).toBe(true);
    // getInfo() floors token counts; elapsed milliseconds add a tiny refill, so
    // round before comparing instead of asserting exact integers.
    const afterFive = limiter.getInfo('k');
    expect(afterFive.limit).toBe(20);
    // Sub-millisecond refill can shift counts by one after floor().
    expect([4, 5]).toContain(afterFive.current);
    expect([15, 16]).toContain(afterFive.remaining);
    expect(limiter.consume('k', 15)).toBe(true);
    expect(limiter.consume('k', 1)).toBe(false);
    const afterFull = limiter.getInfo('k');
    expect([19, 20]).toContain(afterFull.current);
    expect(afterFull.remaining).toBeLessThanOrEqual(1);

    // Short window refills 20 tokens per 100ms -> 30ms yields ~6 tokens.
    const fast = new TokenBucketRateLimiter({ windowMs: 100, maxRequests: 20 });
    expect(fast.consume('k', 20)).toBe(true);
    expect(fast.consume('k', 1)).toBe(false);
    await wait(30);
    expect(fast.consume('k', 1)).toBe(true);
  });

  test('middleware consumes tokens and returns 429 with headers when empty', async () => {
    const onLimitReached: string[] = [];
    const limiter = tokenBucket({
      windowMs: 60_000,
      maxRequests: 1,
      onLimitReached: (_req, key) => onLimitReached.push(key),
    });
    const mw = limiter.createMiddleware();

    const first = await mw(new Request('http://localhost'), async () => new Response('ok'));
    expect(first.status).toBe(200);

    const second = await mw(new Request('http://localhost'), async () => new Response('ok'));
    expect(second.status).toBe(429);
    expect(second.headers.get('Retry-After')).toBe('60');
    expect(second.headers.get('X-RateLimit-Remaining')).toBe('0');
    expect((await second.json()).statusCode).toBe(429);
    expect(onLimitReached).toEqual(['unknown']);
  });
});

describe('Sanitizer helpers', () => {
  test('escapeHtml and unescapeHtml round-trip special characters', () => {
    const raw = '<script>alert("x&y\'/=' + String.fromCharCode(96) + ')';
    const escaped = escapeHtml(raw);
    expect(escaped).not.toContain('<');
    expect(escaped).toContain('&amp;');
    expect(unescapeHtml(escaped)).toBe(raw);
    expect(unescapeHtml('plain &unknown; text')).toBe('plain &unknown; text');
  });

  test('stripHtml removes tags and script/style blocks with their content', () => {
    expect(stripHtml('<b>Hello</b> <i>world</i>')).toBe('Hello world');
    expect(stripHtml('<script>alert(1)</script>safe')).toBe('safe');
    expect(stripHtml('<style>body{}</style>text')).toBe('text');
    expect(stripHtml('<SCRIPT type="x">bad()</SCRIPT>ok')).toBe('ok');
  });

  test('sanitizeHtml drops all tags when no allowlist and filters unsafe tags/attributes', () => {
    expect(sanitizeHtml('<p>Hello</p>')).toBe('Hello');
    expect(sanitizeHtml('<script>bad()</script><b>keep</b>')).toBe('keep');

    const allowed = sanitizeHtml(
      `<p class="lead" onclick="evil()">Hi <a href="https://x.test" title='ok'>link</a><img src=x></p>`,
      {
        allowedTags: ['p', 'a'],
        allowedAttributes: { a: ['href', 'title'], p: ['class'] },
      }
    );
    expect(allowed).toContain('<p class="lead">');
    expect(allowed).not.toContain('onclick');
    expect(allowed).toContain('<a href="https:&#x2F;&#x2F;x.test" title="ok">');
    expect(allowed).not.toContain('<img');
    expect(allowed).toContain('</p>');

    // Closing tag without attributes, disallowed self-closing tags
    expect(sanitizeHtml('<div><span>x</span></div>', { allowedTags: ['div'] })).toBe('<div>x</div>');
  });

  test('sanitizeHtml escapes attribute values', () => {
    const out = sanitizeHtml('<a href=\'javascript:alert(1)&x="2"\'>x</a>', {
      allowedTags: ['a'],
      allowedAttributes: { a: ['href'] },
    });
    expect(out).toBe('<a href="javascript:alert(1)&amp;x&#x3D;&quot;2&quot;">x</a>');
  });

  test('detectSqlInjection matches common patterns and allows benign input', () => {
    expect(detectSqlInjection("SELECT * FROM users")).toBe(true);
    expect(detectSqlInjection("1; DROP TABLE users")).toBe(true);
    expect(detectSqlInjection("admin' OR 1=1 --")).toBe(true);
    expect(detectSqlInjection("hello world")).toBe(false);
    expect(detectSqlInjection("selecting options")).toBe(false);
  });

  test('detectXss matches common payloads and allows benign input', () => {
    expect(detectXss('<script>alert(1)</script>')).toBe(true);
    expect(detectXss('javascript:alert(1)')).toBe(true);
    expect(detectXss('<img src=x onerror=alert(1)>')).toBe(true);
    expect(detectXss('data:text/html;base64,xxx')).toBe(true);
    expect(detectXss('vbscript:msgbox(1)')).toBe(true);
    expect(detectXss('width: expression(alert(1))')).toBe(true);
    expect(detectXss('regular text')).toBe(false);
  });

  test('sanitizeString applies trim, normalize, stripHtml/escape, and maxLength', () => {
    expect(sanitizeString('  <b> hi </b>  ')).toBe(' hi ');
    expect(sanitizeString('  <b>hi</b>  ')).toBe('hi');
    expect(sanitizeString('  too   many   spaces  ', { normalizeWhitespace: true, stripHtml: false })).toBe(' too many spaces ');
    expect(sanitizeString('  too   many   spaces  ', { normalizeWhitespace: true, stripHtml: false, trimWhitespace: false })).toBe(' too many spaces ');
    expect(sanitizeString('<b>&</b>', { stripHtml: false, escapeHtml: true })).toBe('&lt;b&gt;&amp;&lt;&#x2F;b&gt;');
    expect(sanitizeString('abcdefghi', { maxLength: 4 })).toBe('abcd');
    expect(sanitizeString('  abc  ', { trimWhitespace: false, stripHtml: false })).toBe('  abc  ');
  });

  test('sanitizeObject recurses through strings, arrays, nested objects, and primitives', () => {
    const input = {
      name: '  <b>Ada</b> ',
      tags: [' <i>one</i> ', 2],
      nested: { bio: '<script>x</script>bio' },
      count: 3,
      active: true,
      nothing: null,
    };
    const out = sanitizeObject(input);
    expect(out).toEqual({
      name: 'Ada',
      tags: ['one', 2],
      nested: { bio: 'bio' },
      count: 3,
      active: true,
      nothing: null,
    });
  });

  test('SanitizationPipe transforms strings, arrays, objects, and passes primitives', () => {
    const pipe = new SanitizationPipe();
    expect(pipe.transform(' <b>x</b> ')).toBe('x');
    expect(pipe.transform(['<b>a</b>', 1])).toEqual(['a', 1]);
    expect(pipe.transform({ a: '<b>b</b>' })).toEqual({ a: 'b' });
    expect(pipe.transform(5)).toBe(5);
    expect(pipe.transform(null)).toBeNull();
  });

  test('XssPipe rejects payloads and escapes safe strings recursively', () => {
    const pipe = new XssPipe();
    expect(pipe.transform('<b>safe</b>')).toBe('&lt;b&gt;safe&lt;&#x2F;b&gt;');
    expect(() => pipe.transform('<script>alert(1)</script>')).toThrow(BadRequestException);
    expect(() => pipe.transform('<script>alert(1)</script>')).toThrow('XSS attack detected');
    expect(() => pipe.transform(['ok', 'javascript:alert(1)'])).toThrow('XSS attack detected');
    expect(() => pipe.transform({ nested: '<img onerror=x>' })).toThrow('XSS attack detected');
    expect(pipe.transform({ a: '<b>x</b>', n: 1 })).toEqual({ a: '&lt;b&gt;x&lt;&#x2F;b&gt;', n: 1 });
    expect(pipe.transform(42)).toBe(42);
  });

  test('SqlInjectionPipe rejects SQL payloads and passes safe values', () => {
    const pipe = new SqlInjectionPipe();
    expect(pipe.transform('plain text')).toBe('plain text');
    expect(() => pipe.transform("1 OR 1=1")).toThrow('SQL injection attempt detected');
    expect(() => pipe.transform(['ok', 'DROP TABLE x'])).toThrow('SQL injection attempt detected');
    expect(() => pipe.transform({ q: 'SELECT * FROM t' })).toThrow('SQL injection attempt detected');
    expect(pipe.transform({ q: 'safe', n: 1 })).toEqual({ q: 'safe', n: 1 });
    expect(pipe.transform(7)).toBe(7);
  });
});

describe('HelmetMiddleware', () => {
  test('default headers are applied and X-Powered-By removed', () => {
    const helmet = new HelmetMiddleware();
    const res: any = { headers: { 'X-Powered-By': 'Express' } };
    let nextCalled = false;
    helmet.use(new Request('http://localhost'), res, () => { nextCalled = true; });

    expect(nextCalled).toBe(true);
    expect(res.headers['X-Powered-By']).toBeUndefined();
    expect(res.headers['X-Content-Type-Options']).toBe('nosniff');
    expect(res.headers['X-XSS-Protection']).toBe('0');
    expect(res.headers['X-Download-Options']).toBe('noopen');
    expect(res.headers['X-Frame-Options']).toBe('SAMEORIGIN');
    expect(res.headers['Strict-Transport-Security']).toBe('max-age=15552000; includeSubDomains');
    expect(res.headers['X-DNS-Prefetch-Control']).toBe('off');
    expect(res.headers['Referrer-Policy']).toBe('no-referrer');
    expect(res.headers['Cross-Origin-Opener-Policy']).toBe('same-origin');
    expect(res.headers['Cross-Origin-Resource-Policy']).toBe('same-origin');
    expect(res.headers['Origin-Agent-Cluster']).toBe('?1');
    expect(res.headers['X-Permitted-Cross-Domain-Policies']).toBe('none');
    expect(res.headers['Content-Security-Policy']).toBeUndefined();
    expect(res.headers['Cross-Origin-Embedder-Policy']).toBeUndefined();
  });

  test('options can disable and customize headers', () => {
    const helmet = new HelmetMiddleware({
      contentSecurityPolicy: {
        directives: {
          'default-src': ["'self'"],
          'script-src': "'self' https:",
          'upgrade-insecure-requests': true,
          'unsafe-eval': false,
        },
      },
      crossOriginEmbedderPolicy: { policy: 'require-corp' },
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
      dnsPrefetchControl: { allow: true },
      frameguard: { action: 'deny' },
      hidePoweredBy: false,
      hsts: { maxAge: 1000, includeSubDomains: false, preload: true },
      ieNoOpen: false,
      noSniff: false,
      originAgentCluster: false,
      permittedCrossDomainPolicies: false,
      referrerPolicy: { policy: ['no-referrer', 'no-referrer-when-downgrade'] },
      xssFilter: false,
    });
    const headers = helmet.getHeaders();
    expect(headers['Content-Security-Policy']).toBe(
      "default-src 'self'; script-src 'self' https:; upgrade-insecure-requests"
    );
    expect(headers['Cross-Origin-Embedder-Policy']).toBe('require-corp');
    expect(headers['Cross-Origin-Opener-Policy']).toBeUndefined();
    expect(headers['Cross-Origin-Resource-Policy']).toBeUndefined();
    expect(headers['X-DNS-Prefetch-Control']).toBe('on');
    expect(headers['X-Frame-Options']).toBe('DENY');
    expect(headers['Strict-Transport-Security']).toBe('max-age=1000; preload');
    expect(headers['X-Powered-By']).toBeUndefined();
    expect(headers['X-Content-Type-Options']).toBeUndefined();
    expect(headers['X-XSS-Protection']).toBeUndefined();
    expect(headers['X-Download-Options']).toBeUndefined();
    expect(headers['Origin-Agent-Cluster']).toBeUndefined();
    expect(headers['X-Permitted-Cross-Domain-Policies']).toBeUndefined();
    expect(headers['Referrer-Policy']).toBe('no-referrer,no-referrer-when-downgrade');
  });

  test('CSP report-only header, boolean option forms, default CSP object', () => {
    const reportOnly = new HelmetMiddleware({
      contentSecurityPolicy: { reportOnly: true, directives: { 'default-src': ["'none'"] } },
    });
    expect(reportOnly.getHeaders()['Content-Security-Policy-Report-Only']).toBe("default-src 'none'");
    expect(reportOnly.getHeaders()['Content-Security-Policy']).toBeUndefined();

    const booleanForms = new HelmetMiddleware({
      dnsPrefetchControl: true,
      frameguard: true,
      hsts: true,
      referrerPolicy: true,
      crossOriginOpenerPolicy: true,
      crossOriginResourcePolicy: true,
      crossOriginEmbedderPolicy: true,
      permittedCrossDomainPolicies: true,
    });
    const headers = booleanForms.getHeaders();
    expect(headers['X-DNS-Prefetch-Control']).toBe('off');
    expect(headers['X-Frame-Options']).toBe('SAMEORIGIN');
    expect(headers['Strict-Transport-Security']).toBe('max-age=15552000; includeSubDomains');
    expect(headers['Referrer-Policy']).toBe('no-referrer');
    expect(headers['Cross-Origin-Opener-Policy']).toBe('same-origin');
    expect(headers['Cross-Origin-Resource-Policy']).toBe('same-origin');
    expect(headers['Cross-Origin-Embedder-Policy']).toBe('require-corp');
    expect(headers['X-Permitted-Cross-Domain-Policies']).toBe('none');

    // An empty policy produces an empty string, which is removed from res.headers.
    const emptyCsp = new HelmetMiddleware({ contentSecurityPolicy: { directives: {} } });
    expect(emptyCsp.getHeaders()['Content-Security-Policy']).toBeUndefined();
  });

  test('use without res.headers still calls next', () => {
    const helmet = new HelmetMiddleware();
    let called = false;
    helmet.use(new Request('http://localhost'), {}, () => { called = true; });
    expect(called).toBe(true);
  });
});

describe('CsrfMiddleware', () => {
  test('GET requests ensure a secret cookie and pass through', async () => {
    const csrf = new CsrfMiddleware();
    const req: any = { method: 'GET', headers: {} };
    const res: any = { headers: {} };
    let called = false;
    await csrf.use(req, res, () => { called = true; });
    expect(called).toBe(true);
    expect(Array.isArray(res.headers['Set-Cookie'])).toBe(true);
    const cookie = res.headers['Set-Cookie'][0];
    expect(cookie).toMatch(/^_csrf=[0-9a-f]{64}; Path=\/; Max-Age=86400; HttpOnly; Secure; SameSite=strict$/);

    // Second GET reuses the cookie and does not append another one.
    const req2: any = { method: 'HEAD', headers: { cookie: cookie.split(';')[0] } };
    const res2: any = { headers: { 'Set-Cookie': ['existing=1'] } };
    await csrf.use(req2, res2, () => {});
    expect(res2.headers['Set-Cookie']).toEqual(['existing=1']);

    const optionsReq: any = { method: 'OPTIONS', session: {}, headers: {} };
    await csrf.use(optionsReq, { headers: {} }, () => {});
    expect(optionsReq.session.csrfSecret).toMatch(/^[0-9a-f]{64}$/);
  });

  test('generateToken + use validates token from body, header, and query', async () => {
    const csrf = new CsrfMiddleware({ cookie: { secure: false, httpOnly: false } });
    const res: any = { headers: {} };
    const req: any = { method: 'GET', headers: {} };
    const token = await csrf.generateToken(req, res);
    expect(token).toMatch(/^[0-9a-f]{32}\.[0-9a-f]{64}$/);
    const firstSecret = res.headers['Set-Cookie'][0].split(';')[0].split('=')[1];
    expect(firstSecret).toMatch(/^[0-9a-f]{64}$/);

    // Without a session, each generateToken call issues a fresh cookie secret;
    // pair the token with the most recently issued secret.
    const validToken = await csrf.generateToken(req, res);
    const cookieHeader = res.headers['Set-Cookie'][res.headers['Set-Cookie'].length - 1]
      .split(';')[0];
    for (const request of [
      { method: 'POST', headers: { cookie: cookieHeader }, body: { _csrf: validToken } },
      { method: 'POST', headers: { cookie: cookieHeader, 'x-csrf-token': validToken } },
      { method: 'POST', headers: { cookie: cookieHeader, 'x-xsrf-token': validToken } },
      { method: 'POST', headers: { cookie: cookieHeader }, query: { _csrf: validToken } },
      { method: 'POST', session: { csrfSecret: cookieHeader.split('=')[1] }, body: { csrfToken: validToken } },
    ]) {
      let passed = false;
      await csrf.use(request, { headers: {} }, () => { passed = true; });
      expect(passed).toBe(true);
    }
  });

  test('rejects missing secret, missing token, malformed token, and wrong token', async () => {
    const csrf = new CsrfMiddleware();
    const res: any = { headers: {} };
    const req: any = { method: 'GET', headers: {} };
    const token = await csrf.generateToken(req, res);
    const secret = res.headers['Set-Cookie'][0].split(';')[0].split('=')[1];

    await expect(csrf.use({ method: 'POST', headers: {} }, { headers: {} }, () => {}))
      .rejects.toThrow('CSRF secret not found');

    await expect(csrf.use({ method: 'POST', headers: { cookie: `_csrf=${secret}` } }, { headers: {} }, () => {}))
      .rejects.toThrow('CSRF token not found');

    await expect(csrf.use(
      { method: 'POST', headers: { cookie: `_csrf=${secret}` }, body: { _csrf: 'malformed' } },
      { headers: {} },
      () => {}
    )).rejects.toThrow('Invalid CSRF token');

    await expect(csrf.use(
      { method: 'POST', headers: { cookie: `_csrf=${secret}` }, body: { _csrf: token.replace(/.$/, (c) => c === 'a' ? 'b' : 'a') } },
      { headers: {} },
      () => {}
    )).rejects.toThrow('Invalid CSRF token');

    const err = new CsrfException('custom');
    expect(err).toBeInstanceOf(HttpException);
    expect(err.getStatus()).toBe(403);
    expect(err.statusCode).toBe(403);
    expect(err.name).toBe('CsrfException');
    expect(new CsrfException().message).toBe('Invalid CSRF token');
  });

  test('custom token extractor, custom cookie options, and session-based generateToken', async () => {
    const csrf = new CsrfMiddleware({
      getToken: (req) => req.headers['x-my-token'] ?? null,
      cookie: { name: 'xsrf', path: '/app', httpOnly: false, secure: false, sameSite: 'lax', maxAge: 60 },
      sessionKey: 'mySecret',
    });
    const req: any = { method: 'POST', headers: {}, session: {} };
    const res: any = { headers: {} };
    const token = await csrf.generateToken(req, res);
    expect(req.session.mySecret).toMatch(/^[0-9a-f]{64}$/);
    expect(res.headers['Set-Cookie'][0]).toBe(
      `xsrf=${req.session.mySecret}; Path=/app; Max-Age=60; SameSite=lax`
    );

    let passed = false;
    // Secret is read from the session, but the custom extractor finds no token.
    await expect(
      csrf.use({ method: 'POST', headers: {}, session: { mySecret: req.session.mySecret } }, {}, () => {})
    ).rejects.toThrow('CSRF token not found');
    expect(passed).toBe(false);

    await csrf.use(
      { method: 'POST', session: { mySecret: req.session.mySecret }, headers: { 'x-my-token': token } },
      { headers: {} },
      () => { passed = true; }
    );
    expect(passed).toBe(true);
  });
});

describe('CryptoUtils', () => {
  const cryptoUtils = new CryptoUtils();

  test('randomBytes, randomUUID, generateSecret, base64 helpers', async () => {
    const bytes = await cryptoUtils.randomBytes(16);
    expect(bytes).toMatch(/^[0-9a-f]{32}$/);
    expect(await cryptoUtils.randomBytes(16)).not.toBe(bytes);
    expect(await cryptoUtils.randomUUID()).toMatch(/^[0-9a-f-]{36}$/);
    expect(cryptoUtils.generateSecret()).toHaveLength(32);
    expect(cryptoUtils.generateSecret(8)).toMatch(/^[A-Za-z0-9]{8}$/);

    expect(cryptoUtils.base64Encode('hello')).toBe('aGVsbG8=');
    expect(cryptoUtils.base64Decode('aGVsbG8=')).toBe('hello');
    const encoded = cryptoUtils.base64UrlEncode('a+b/c?');
    expect(encoded).not.toMatch(/[+/=]/);
    expect(cryptoUtils.base64UrlDecode(encoded)).toBe('a+b/c?');
    // Padding length variations
    expect(cryptoUtils.base64UrlDecode(cryptoUtils.base64UrlEncode('x'))).toBe('x');
  });

  test('hash, hmac, verifyHmac, timingSafeEqual', async () => {
    const sha256 = await cryptoUtils.hash('orbit');
    expect(sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(sha256).toBe(await cryptoUtils.hash('orbit', 'SHA-256'));
    expect(await cryptoUtils.hash('orbit', 'SHA-512')).toHaveLength(128);
    expect(await cryptoUtils.hash('orbit', 'SHA-1')).toHaveLength(40);
    expect(await cryptoUtils.hash('orbit', 'SHA-384')).toHaveLength(96);
    expect(await cryptoUtils.hash('other')).not.toBe(sha256);

    const mac = await cryptoUtils.hmac('secret-key', 'message');
    expect(mac).toMatch(/^[0-9a-f]{64}$/);
    expect(await cryptoUtils.verifyHmac('secret-key', 'message', mac)).toBe(true);
    expect(await cryptoUtils.verifyHmac('secret-key', 'message', 'bad')).toBe(false);
    expect(await cryptoUtils.verifyHmac('other-key', 'message', mac)).toBe(false);
    expect(await cryptoUtils.hmac('secret-key', 'message', 'SHA-512')).toHaveLength(128);

    expect(cryptoUtils.timingSafeEqual('abc', 'abc')).toBe(true);
    expect(cryptoUtils.timingSafeEqual('abc', 'abd')).toBe(false);
    expect(cryptoUtils.timingSafeEqual('abc', 'abcd')).toBe(false);
  });

  test('encrypt and decrypt round-trip for AES-GCM', async () => {
    const encrypted = await cryptoUtils.encrypt('top secret', 'passphrase');
    expect(encrypted.ciphertext).toMatch(/^[0-9a-f]+$/);
    expect(encrypted.iv).toHaveLength(24);
    expect(await cryptoUtils.decrypt(encrypted.ciphertext, 'passphrase', encrypted.iv)).toBe('top secret');
    await expect(cryptoUtils.decrypt(encrypted.ciphertext, 'wrong', encrypted.iv)).rejects.toThrow();
  });
});

describe('SecurityModule wiring', () => {
  test('forRoot provides all middleware and crypto utilities by default', () => {
    const dyn = SecurityModule.forRoot();
    expect(dyn.global).toBe(true);
    const tokens = dyn.providers!.map((p: any) => p.provide);
    expect(tokens).toContain(SECURITY_MODULE_OPTIONS);
    expect(tokens).toContain(CRYPTO_UTILS);
    expect(tokens).toContain(HELMET_MIDDLEWARE);
    expect(tokens).toContain(CSRF_MIDDLEWARE);
    expect(dyn.exports).toContain(HELMET_MIDDLEWARE);
    expect(dyn.exports).toContain(CSRF_MIDDLEWARE);

    const helmetFactory = (dyn.providers!.find((p: any) => (p as any).provide === HELMET_MIDDLEWARE) as any).useFactory;
    expect(helmetFactory({ helmet: { noSniff: false } })).toBeInstanceOf(HelmetMiddleware);
    expect(helmetFactory({})).toBeInstanceOf(HelmetMiddleware);

    const csrfFactory = (dyn.providers!.find((p: any) => (p as any).provide === CSRF_MIDDLEWARE) as any).useFactory;
    expect(csrfFactory({ csrf: { ignoreMethods: ['GET'] } }, new CryptoUtils())).toBeInstanceOf(CsrfMiddleware);
    expect(csrfFactory({}, new CryptoUtils())).toBeInstanceOf(CsrfMiddleware);

    const cryptoFactory = (dyn.providers!.find((p: any) => (p as any).provide === CRYPTO_UTILS) as any).useFactory;
    expect(cryptoFactory()).toBeInstanceOf(CryptoUtils);
  });

  test('forRoot can disable helmet/csrf and choose global flag', () => {
    const dyn = SecurityModule.forRoot({ helmet: false, csrf: false, isGlobal: false });
    const tokens = dyn.providers!.map((p: any) => p.provide);
    expect(dyn.global).toBe(false);
    expect(tokens).not.toContain(HELMET_MIDDLEWARE);
    expect(tokens).not.toContain(CSRF_MIDDLEWARE);
    expect(dyn.exports).not.toContain(HELMET_MIDDLEWARE);
  });

  test('forRootAsync returns dynamic module with factories', async () => {
    const dyn = SecurityModule.forRootAsync({
      imports: [{ module: 'x' } as any],
      inject: ['CONFIG'],
      useFactory: async () => ({ helmet: { noSniff: false }, csrf: false }),
      isGlobal: false,
    });
    expect(dyn.global).toBe(false);
    expect(dyn.imports).toHaveLength(1);
    const tokens = dyn.providers!.map((p: any) => p.provide);
    expect(tokens).toContain(SECURITY_MODULE_OPTIONS);
    expect(tokens).toContain(HELMET_MIDDLEWARE);
    expect(tokens).toContain(CSRF_MIDDLEWARE);

    const helmetFactory = (dyn.providers!.find((p: any) => (p as any).provide === HELMET_MIDDLEWARE) as any).useFactory;
    expect(helmetFactory({ helmet: false })).toBeNull();
    expect(helmetFactory({})).toBeInstanceOf(HelmetMiddleware);

    const csrfFactory = (dyn.providers!.find((p: any) => (p as any).provide === CSRF_MIDDLEWARE) as any).useFactory;
    expect(csrfFactory({ csrf: false })).toBeNull();
    expect(csrfFactory({})).toBeInstanceOf(CsrfMiddleware);

    const optionsFactory = (dyn.providers!.find((p: any) => (p as any).provide === SECURITY_MODULE_OPTIONS) as any).useFactory;
    expect(await optionsFactory()).toEqual({ helmet: { noSniff: false }, csrf: false });
  });
});
