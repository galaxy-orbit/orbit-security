export interface HelmetOptions {
  contentSecurityPolicy?: boolean | ContentSecurityPolicyOptions;
  crossOriginEmbedderPolicy?: boolean | { policy: 'require-corp' | 'credentialless' | 'unsafe-none' };
  crossOriginOpenerPolicy?: boolean | { policy: 'same-origin' | 'same-origin-allow-popups' | 'unsafe-none' };
  crossOriginResourcePolicy?: boolean | { policy: 'same-origin' | 'same-site' | 'cross-origin' };
  dnsPrefetchControl?: boolean | { allow: boolean };
  frameguard?: boolean | { action: 'deny' | 'sameorigin' };
  hidePoweredBy?: boolean;
  hsts?: boolean | HstsOptions;
  ieNoOpen?: boolean;
  noSniff?: boolean;
  originAgentCluster?: boolean;
  permittedCrossDomainPolicies?: boolean | { permittedPolicies: 'none' | 'master-only' | 'by-content-type' | 'all' };
  referrerPolicy?: boolean | { policy: ReferrerPolicy | ReferrerPolicy[] };
  xssFilter?: boolean;
}

export interface ContentSecurityPolicyOptions {
  directives?: Record<string, string[] | string | boolean>;
  reportOnly?: boolean;
}

export interface HstsOptions {
  maxAge?: number;
  includeSubDomains?: boolean;
  preload?: boolean;
}

export type ReferrerPolicy = 
  | 'no-referrer'
  | 'no-referrer-when-downgrade'
  | 'origin'
  | 'origin-when-cross-origin'
  | 'same-origin'
  | 'strict-origin'
  | 'strict-origin-when-cross-origin'
  | 'unsafe-url';

const DEFAULT_OPTIONS: HelmetOptions = {
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  crossOriginOpenerPolicy: { policy: 'same-origin' },
  crossOriginResourcePolicy: { policy: 'same-origin' },
  dnsPrefetchControl: { allow: false },
  frameguard: { action: 'sameorigin' },
  hidePoweredBy: true,
  hsts: { maxAge: 15552000, includeSubDomains: true },
  ieNoOpen: true,
  noSniff: true,
  originAgentCluster: true,
  permittedCrossDomainPolicies: { permittedPolicies: 'none' },
  referrerPolicy: { policy: 'no-referrer' },
  xssFilter: true,
};

export class HelmetMiddleware {
  private readonly options: HelmetOptions;

  constructor(options: HelmetOptions = {}) {
    this.options = { ...DEFAULT_OPTIONS, ...options };
  }

  use(req: Request, res: any, next: () => void): void {
    const headers: Record<string, string> = {};

    if (this.options.hidePoweredBy !== false) {
      headers['X-Powered-By'] = '';
    }

    if (this.options.noSniff !== false) {
      headers['X-Content-Type-Options'] = 'nosniff';
    }

    if (this.options.xssFilter !== false) {
      headers['X-XSS-Protection'] = '0';
    }

    if (this.options.ieNoOpen !== false) {
      headers['X-Download-Options'] = 'noopen';
    }

    if (this.options.frameguard !== false) {
      const action = typeof this.options.frameguard === 'object'
        ? this.options.frameguard.action
        : 'sameorigin';
      headers['X-Frame-Options'] = action.toUpperCase();
    }

    if (this.options.hsts !== false) {
      const hstsOpts = typeof this.options.hsts === 'object' 
        ? this.options.hsts 
        : { maxAge: 15552000, includeSubDomains: true };
      let value = `max-age=${hstsOpts.maxAge || 15552000}`;
      if (hstsOpts.includeSubDomains) value += '; includeSubDomains';
      if (hstsOpts.preload) value += '; preload';
      headers['Strict-Transport-Security'] = value;
    }

    if (this.options.dnsPrefetchControl !== false) {
      const allow = typeof this.options.dnsPrefetchControl === 'object'
        ? this.options.dnsPrefetchControl.allow
        : false;
      headers['X-DNS-Prefetch-Control'] = allow ? 'on' : 'off';
    }

    if (this.options.referrerPolicy !== false) {
      const policy = typeof this.options.referrerPolicy === 'object'
        ? this.options.referrerPolicy.policy
        : 'no-referrer';
      headers['Referrer-Policy'] = Array.isArray(policy) ? policy.join(',') : policy;
    }

    if (this.options.crossOriginOpenerPolicy !== false) {
      const policy = typeof this.options.crossOriginOpenerPolicy === 'object'
        ? this.options.crossOriginOpenerPolicy.policy
        : 'same-origin';
      headers['Cross-Origin-Opener-Policy'] = policy;
    }

    if (this.options.crossOriginResourcePolicy !== false) {
      const policy = typeof this.options.crossOriginResourcePolicy === 'object'
        ? this.options.crossOriginResourcePolicy.policy
        : 'same-origin';
      headers['Cross-Origin-Resource-Policy'] = policy;
    }

    if (this.options.crossOriginEmbedderPolicy !== false && this.options.crossOriginEmbedderPolicy) {
      const policy = typeof this.options.crossOriginEmbedderPolicy === 'object'
        ? this.options.crossOriginEmbedderPolicy.policy
        : 'require-corp';
      headers['Cross-Origin-Embedder-Policy'] = policy;
    }

    if (this.options.originAgentCluster !== false) {
      headers['Origin-Agent-Cluster'] = '?1';
    }

    if (this.options.permittedCrossDomainPolicies !== false) {
      const policy = typeof this.options.permittedCrossDomainPolicies === 'object'
        ? this.options.permittedCrossDomainPolicies.permittedPolicies
        : 'none';
      headers['X-Permitted-Cross-Domain-Policies'] = policy;
    }

    if (this.options.contentSecurityPolicy && typeof this.options.contentSecurityPolicy === 'object') {
      const csp = this.buildContentSecurityPolicy(this.options.contentSecurityPolicy);
      const headerName = this.options.contentSecurityPolicy.reportOnly
        ? 'Content-Security-Policy-Report-Only'
        : 'Content-Security-Policy';
      headers[headerName] = csp;
    }

    if (res.headers) {
      for (const [key, value] of Object.entries(headers)) {
        if (value === '') {
          delete res.headers[key];
        } else {
          res.headers[key] = value;
        }
      }
    }

    next();
  }

  private buildContentSecurityPolicy(options: ContentSecurityPolicyOptions): string {
    const directives = options.directives || {};
    const parts: string[] = [];

    for (const [key, value] of Object.entries(directives)) {
      if (value === false) continue;
      if (value === true) {
        parts.push(key);
      } else if (Array.isArray(value)) {
        parts.push(`${key} ${value.join(' ')}`);
      } else {
        parts.push(`${key} ${value}`);
      }
    }

    return parts.join('; ');
  }

  getHeaders(req?: Request): Record<string, string> {
    const headers: Record<string, string> = {};
    const mockRes = { headers };
    this.use(req || new Request('http://localhost'), mockRes, () => {});
    return headers;
  }
}
