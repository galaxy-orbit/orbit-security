import type { DynamicModule } from '@galaxy-stack/orbit-core';
import { HelmetMiddleware, type HelmetOptions } from './middleware/helmet.middleware';
import { CsrfMiddleware, type CsrfOptions } from './middleware/csrf.middleware';
import { CryptoUtils } from './utils/crypto.utils';

export const HELMET_MIDDLEWARE = Symbol('HELMET_MIDDLEWARE');
export const CSRF_MIDDLEWARE = Symbol('CSRF_MIDDLEWARE');
export const CRYPTO_UTILS = Symbol('CRYPTO_UTILS');

export interface SecurityModuleOptions {
  helmet?: HelmetOptions | false;
  csrf?: CsrfOptions | false;
  isGlobal?: boolean;
}

export const SECURITY_MODULE_OPTIONS = Symbol('SECURITY_MODULE_OPTIONS');

export class SecurityModule {
  static forRoot(options: SecurityModuleOptions = {}): DynamicModule {
    const providers: any[] = [
      {
        provide: SECURITY_MODULE_OPTIONS,
        useValue: options,
      },
      {
        provide: CRYPTO_UTILS,
        useFactory: () => new CryptoUtils(),
      },
      {
        provide: CryptoUtils,
        useExisting: CRYPTO_UTILS,
      },
    ];

    const exports: any[] = [SECURITY_MODULE_OPTIONS, CRYPTO_UTILS, CryptoUtils];

    if (options.helmet !== false) {
      providers.push({
        provide: HELMET_MIDDLEWARE,
        useFactory: (opts: SecurityModuleOptions) => new HelmetMiddleware(opts.helmet || {}),
        inject: [SECURITY_MODULE_OPTIONS],
      });
      providers.push({
        provide: HelmetMiddleware,
        useExisting: HELMET_MIDDLEWARE,
      });
      exports.push(HELMET_MIDDLEWARE, HelmetMiddleware);
    }

    if (options.csrf !== false) {
      providers.push({
        provide: CSRF_MIDDLEWARE,
        useFactory: (opts: SecurityModuleOptions, cryptoUtils: CryptoUtils) => {
          return new CsrfMiddleware(opts.csrf || {});
        },
        inject: [SECURITY_MODULE_OPTIONS, CRYPTO_UTILS],
      });
      providers.push({
        provide: CsrfMiddleware,
        useExisting: CSRF_MIDDLEWARE,
      });
      exports.push(CSRF_MIDDLEWARE, CsrfMiddleware);
    }

    return {
      module: SecurityModule,
      global: options.isGlobal ?? true,
      providers,
      exports,
    };
  }

  static forRootAsync(options: {
    imports?: any[];
    useFactory: (...args: any[]) => Promise<SecurityModuleOptions> | SecurityModuleOptions;
    inject?: any[];
    isGlobal?: boolean;
  }): DynamicModule {
    return {
      module: SecurityModule,
      global: options.isGlobal ?? true,
      imports: options.imports || [],
      providers: [
        {
          provide: SECURITY_MODULE_OPTIONS,
          useFactory: options.useFactory,
          inject: options.inject || [],
        },
        {
          provide: CRYPTO_UTILS,
          useFactory: () => new CryptoUtils(),
        },
        {
          provide: CryptoUtils,
          useExisting: CRYPTO_UTILS,
        },
        {
          provide: HELMET_MIDDLEWARE,
          useFactory: (opts: SecurityModuleOptions) => {
            if (opts.helmet === false) return null;
            return new HelmetMiddleware(opts.helmet || {});
          },
          inject: [SECURITY_MODULE_OPTIONS],
        },
        {
          provide: HelmetMiddleware,
          useExisting: HELMET_MIDDLEWARE,
        },
        {
          provide: CSRF_MIDDLEWARE,
          useFactory: (opts: SecurityModuleOptions) => {
            if (opts.csrf === false) return null;
            return new CsrfMiddleware(opts.csrf || {});
          },
          inject: [SECURITY_MODULE_OPTIONS],
        },
        {
          provide: CsrfMiddleware,
          useExisting: CSRF_MIDDLEWARE,
        },
      ],
      exports: [
        SECURITY_MODULE_OPTIONS,
        CRYPTO_UTILS,
        CryptoUtils,
        HELMET_MIDDLEWARE,
        HelmetMiddleware,
        CSRF_MIDDLEWARE,
        CsrfMiddleware,
      ],
    };
  }
}
