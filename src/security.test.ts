import { describe, test, expect } from 'bun:test';
import {
  escapeHtml, unescapeHtml, stripHtml, sanitizeHtml,
  sanitizeString, sanitizeObject, detectSqlInjection, detectXss,
} from './sanitizer';
import { SlidingWindowRateLimiter } from './rate-limiter';

describe('sanitizeString', () => {
  test('strips HTML by default', () => {
    expect(sanitizeString('<script>alert(1)</script>hello')).toBe('hello');
  });

  test('trim whitespace by default', () => {
    expect(sanitizeString('  spaced  ')).toBe('spaced');
  });

  test('escapeHtml encodes all entities', () => {
    const input = '<img src="x" onerror="alert(1)">';
    const out = escapeHtml(input);
    expect(out).not.toContain('<img');
    expect(out).toContain('&lt;');
    expect(out).toContain('&quot;');
  });

  test('unescapeHtml reverses escapeHtml', () => {
    const original = "<a href=\"/x\">it's ok</a> & quotes";
    const escaped = escapeHtml(original);
    expect(unescapeHtml(escaped)).toBe(original);
  });

  test('stripHtml removes all tags', () => {
    expect(stripHtml('<b>bold</b> and <i>italic</i>')).toBe('bold and italic');
  });

  test('sanitizeHtml keeps allowed tags only', () => {
    const out = sanitizeHtml('<b>keep</b><script>evil()</script>', { allowedTags: ['b'] });
    expect(out).toBe('<b>keep</b>');
  });

  test('sanitizeHtml drops disallowed attributes', () => {
    const out = sanitizeHtml('<a href="https://x.com" onclick="evil()">link</a>', {
      allowedTags: ['a'],
      allowedAttributes: { a: ['href'] },
    });
    expect(out).not.toContain('onclick');
    expect(out).toContain('href');
  });

  test('normalizeWhitespace collapses runs', () => {
    expect(sanitizeString('a   b\t\tc', { trimWhitespace: false, normalizeWhitespace: true, stripHtml: false })).toBe('a b c');
  });

  test('maxLength truncates', () => {
    expect(sanitizeString('abcdefgh', { maxLength: 4, trimWhitespace: false })).toBe('abcd');
  });
});

describe('sanitizeObject', () => {
  test('sanitizes nested strings, arrays, and keeps other types', () => {
    const input: any = {
      name: '  <b>x</b>  ',
      tags: ['<i>a</i>', 'clean', 42],
      count: 5,
      active: false,
      nested: { note: '<script>x</script>' },
    };
    const out: any = sanitizeObject(input);
    expect(out.name).toBe('x');
    expect(out.tags[0]).toBe('a');
    expect(out.tags[1]).toBe('clean');
    expect(out.tags[2]).toBe(42);
    expect(out.count).toBe(5);
    expect(out.active).toBe(false);
    expect(out.nested.note).toBe(''); // script content must be removed entirely
  });
});

describe('detectSqlInjection', () => {
  test('flags classic payloads', () => {
    expect(detectSqlInjection("1' OR 1=1 --")).toBe(true);
    expect(detectSqlInjection('DROP TABLE users')).toBe(true);
    expect(detectSqlInjection("admin'--")).toBe(true);
    expect(detectSqlInjection('SELECT * FROM users')).toBe(true);
    expect(detectSqlInjection('1; DELETE FROM users')).toBe(true);
  });

  test('ignores benign text', () => {
    expect(detectSqlInjection('hello world')).toBe(false);
    expect(detectSqlInjection('orbit framework 2026')).toBe(false);
  });
});

describe('detectXss', () => {
  test('flags script injection vectors', () => {
    expect(detectXss('<script>alert(1)</script>')).toBe(true);
    expect(detectXss('javascript:void(0)')).toBe(true);
    expect(detectXss('<div onclick="evil()">x</div>')).toBe(true);
    expect(detectXss('data:text/html;base64,...')).toBe(true);
  });

  test('ignores benign text', () => {
    expect(detectXss('just a normal sentence')).toBe(false);
    expect(detectXss('email: a@b.com')).toBe(false);
  });
});

describe('SlidingWindowRateLimiter', () => {
  const req = (ip: string) => new Request('http://x/api', { headers: { 'x-forwarded-for': ip } });

  test('allows up to maxRequests within window then blocks', async () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxRequests: 3 });
    const mw = limiter.createMiddleware();
    const next = async () => new Response('ok');

    for (let i = 0; i < 3; i++) {
      const res = await mw(req('1.1.1.1'), next);
      expect(res.status).toBe(200);
      expect(res.headers.get('X-RateLimit-Remaining')).toBe(String(2 - i));
    }

    const blocked = await mw(req('1.1.1.1'), next);
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get('Retry-After')).toBeDefined();
    limiter.destroy();
  });

  test('keys are isolated per client IP', async () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxRequests: 1 });
    const mw = limiter.createMiddleware();
    const next = async () => new Response('ok');

    expect((await mw(req('2.2.2.2'), next)).status).toBe(200);
    expect((await mw(req('3.3.3.3'), next)).status).toBe(200);
    expect((await mw(req('2.2.2.2'), next)).status).toBe(429);
    limiter.destroy();
  });

  test('reset(key) clears the limit for that client', async () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxRequests: 1 });
    const mw = limiter.createMiddleware();
    const next = async () => new Response('ok');

    await mw(req('4.4.4.4'), next);
    expect((await mw(req('4.4.4.4'), next)).status).toBe(429);
    limiter.reset('4.4.4.4');
    expect((await mw(req('4.4.4.4'), next)).status).toBe(200);
    limiter.destroy();
  });

  test('keyGenerator can be customized', async () => {
    const limiter = new SlidingWindowRateLimiter({
      windowMs: 60_000,
      maxRequests: 1,
      keyGenerator: (request: Request) => request.headers.get('api-key') || 'none',
    });
    const mw = limiter.createMiddleware();
    const next = async () => new Response('ok');

    const reqWithKey = (key: string) => new Request('http://x/api', { headers: { 'api-key': key } });
    expect((await mw(reqWithKey('gold'), next)).status).toBe(200);
    expect((await mw(reqWithKey('gold'), next)).status).toBe(429);
    expect((await mw(reqWithKey('free'), next)).status).toBe(200);
    limiter.destroy();
  });
});
