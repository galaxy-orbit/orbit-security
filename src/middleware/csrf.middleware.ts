import { HttpException } from '@galaxy-stack/orbit-core';
import { CryptoUtils } from '../utils/crypto.utils';

export interface CsrfOptions {
  cookie?: CsrfCookieOptions;
  ignoreMethods?: string[];
  getToken?: (req: any) => string | null;
  sessionKey?: string;
}

export interface CsrfCookieOptions {
  name?: string;
  path?: string;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'strict' | 'lax' | 'none';
  maxAge?: number;
}

export class CsrfException extends HttpException {
  public readonly statusCode = 403;

  constructor(message: string = 'Invalid CSRF token') {
    super(message, 403);
    this.name = 'CsrfException';
  }
}

const DEFAULT_OPTIONS: CsrfOptions = {
  cookie: {
    name: '_csrf',
    path: '/',
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: 86400,
  },
  ignoreMethods: ['GET', 'HEAD', 'OPTIONS'],
  sessionKey: 'csrfSecret',
};

export class CsrfMiddleware {
  private readonly options: CsrfOptions;
  private readonly crypto: CryptoUtils;

  constructor(options: CsrfOptions = {}) {
    this.options = {
      ...DEFAULT_OPTIONS,
      ...options,
      cookie: { ...DEFAULT_OPTIONS.cookie, ...options.cookie },
    };
    this.crypto = new CryptoUtils();
  }

  async use(req: any, res: any, next: () => void): Promise<void> {
    const method = req.method?.toUpperCase() || 'GET';

    if (this.options.ignoreMethods?.includes(method)) {
      await this.ensureSecret(req, res);
      next();
      return;
    }

    const secret = await this.getSecret(req);
    if (!secret) {
      throw new CsrfException('CSRF secret not found');
    }

    const token = this.getTokenFromRequest(req);
    if (!token) {
      throw new CsrfException('CSRF token not found');
    }

    const isValid = await this.verifyToken(secret, token);
    if (!isValid) {
      throw new CsrfException('Invalid CSRF token');
    }

    next();
  }

  async generateToken(req: any, res: any): Promise<string> {
    let secret = await this.getSecret(req);
    
    if (!secret) {
      secret = await this.crypto.randomBytes(32);
      await this.setSecret(req, res, secret);
    }

    const token = await this.createToken(secret);
    return token;
  }

  private async ensureSecret(req: any, res: any): Promise<void> {
    const secret = await this.getSecret(req);
    if (!secret) {
      const newSecret = await this.crypto.randomBytes(32);
      await this.setSecret(req, res, newSecret);
    }
  }

  private async getSecret(req: any): Promise<string | null> {
    if (req.session && req.session[this.options.sessionKey!]) {
      return req.session[this.options.sessionKey!];
    }

    const cookieName = this.options.cookie?.name || '_csrf';
    const cookies = this.parseCookies(req.headers?.cookie || '');
    return cookies[cookieName] || null;
  }

  private async setSecret(req: any, res: any, secret: string): Promise<void> {
    if (req.session) {
      req.session[this.options.sessionKey!] = secret;
    }

    const cookieOpts = this.options.cookie!;
    const cookieParts = [
      `${cookieOpts.name}=${secret}`,
      `Path=${cookieOpts.path}`,
      `Max-Age=${cookieOpts.maxAge}`,
    ];

    if (cookieOpts.httpOnly) cookieParts.push('HttpOnly');
    if (cookieOpts.secure) cookieParts.push('Secure');
    if (cookieOpts.sameSite) cookieParts.push(`SameSite=${cookieOpts.sameSite}`);

    if (res.headers) {
      const existing = res.headers['Set-Cookie'] || [];
      const cookies = Array.isArray(existing) ? existing : [existing].filter(Boolean);
      cookies.push(cookieParts.join('; '));
      res.headers['Set-Cookie'] = cookies;
    }
  }

  private getTokenFromRequest(req: any): string | null {
    if (this.options.getToken) {
      return this.options.getToken(req);
    }

    const token = req.body?._csrf ||
                  req.body?.csrfToken ||
                  req.headers?.['x-csrf-token'] ||
                  req.headers?.['x-xsrf-token'] ||
                  req.query?._csrf;

    return token || null;
  }

  private async createToken(secret: string): Promise<string> {
    const salt = await this.crypto.randomBytes(16);
    const hash = await this.crypto.hash(`${salt}${secret}`, 'SHA-256');
    return `${salt}.${hash}`;
  }

  private async verifyToken(secret: string, token: string): Promise<boolean> {
    const parts = token.split('.');
    if (parts.length !== 2) return false;

    const [salt, hash] = parts;
    const expectedHash = await this.crypto.hash(`${salt}${secret}`, 'SHA-256');
    
    return this.crypto.timingSafeEqual(hash, expectedHash);
  }

  private parseCookies(cookieHeader: string): Record<string, string> {
    const cookies: Record<string, string> = {};
    
    if (!cookieHeader) return cookies;

    for (const pair of cookieHeader.split(';')) {
      const [name, ...valueParts] = pair.trim().split('=');
      if (name) {
        cookies[name.trim()] = valueParts.join('=').trim();
      }
    }

    return cookies;
  }
}
