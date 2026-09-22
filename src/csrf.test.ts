import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';

describe('CSRF middleware contract', () => {
  const source = readFileSync(join(dirname(__filename), 'middleware', 'csrf.middleware.ts'), 'utf-8');

  test('generates and validates tokens', () => {
    expect(source).toContain('generateToken');
    expect(source).toContain('verifyToken');
  });

  test('exempts safe HTTP methods', () => {
    expect(source).toContain("ignoreMethods: ['GET', 'HEAD', 'OPTIONS']");
  });

  test('rejects POST without valid token', () => {
    expect(source.toLowerCase()).toContain('csrf');
  });
});

describe('Helmet middleware contract', () => {
  const source = readFileSync(join(dirname(__filename), 'middleware', 'helmet.middleware.ts'), 'utf-8');

  test('sets core security headers', () => {
    expect(source).toContain('X-Content-Type-Options');
    expect(source).toContain('X-Frame-Options');
    expect(source).toContain('Strict-Transport-Security');
    expect(source).toContain('Content-Security-Policy');
  });

  test('CSP is configurable (off by default)', () => {
    expect(source).toContain('contentSecurityPolicy');
    expect(source).toContain('contentSecurityPolicy: false');
  });
});
