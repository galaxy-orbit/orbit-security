import { BadRequestException } from '@galaxy-stack/orbit-core';

export interface SanitizerOptions {
  stripHtml?: boolean;
  escapeHtml?: boolean;
  trimWhitespace?: boolean;
  normalizeWhitespace?: boolean;
  maxLength?: number;
  allowedTags?: string[];
  allowedAttributes?: Record<string, string[]>;
}

const DEFAULT_OPTIONS: SanitizerOptions = {
  stripHtml: true,
  escapeHtml: false,
  trimWhitespace: true,
  normalizeWhitespace: false,
};

const HTML_ENTITIES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#x27;',
  '/': '&#x2F;',
  '`': '&#x60;',
  '=': '&#x3D;',
};

// NOTE: these patterns are used with RegExp#test(). None of them may carry the
// global ("g") flag: a stateful lastIndex makes repeated detections alternate
// between true and false across calls.
const SQL_PATTERNS = [
  /(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE|EXEC|UNION|DECLARE)\b)/i,
  /(--)|(;)|(\/\*)|(\*\/)/,
  /(\bOR\b|\bAND\b)\s*\d+\s*=\s*\d+/i,
  /'.*?--/,
  /'\s*(OR|AND)\s*'?\d*'?\s*=\s*'?\d*'?/i,
];

const XSS_PATTERNS = [
  /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/i,
  /javascript:/i,
  /on\w+\s*=/i,
  /data:/i,
  /vbscript:/i,
  /expression\s*\(/i,
];

export function escapeHtml(str: string): string {
  return str.replace(/[&<>"'`=/]/g, (char) => HTML_ENTITIES[char] || char);
}

export function unescapeHtml(str: string): string {
  const reverseEntities: Record<string, string> = {};
  for (const [char, entity] of Object.entries(HTML_ENTITIES)) {
    reverseEntities[entity] = char;
  }
  
  return str.replace(/&(?:amp|lt|gt|quot|#x27|#x2F|#x60|#x3D);/g, 
    (entity) => reverseEntities[entity] || entity
  );
}

export function stripHtml(str: string): string {
  // remove script/style blocks INCLUDING their content — the bare tag
  // stripper would otherwise leave executable payloads behind
  return str
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, '')
    .replace(/<[^>]*>/g, '');
}

export function sanitizeHtml(str: string, options: SanitizerOptions = {}): string {
  const { allowedTags = [], allowedAttributes = {} } = options;
  
  // always drop script/style blocks wholesale, even when allow-listing tags
  str = str.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, '');
  
  if (allowedTags.length === 0) {
    return stripHtml(str);
  }
  
  const tagPattern = /<\/?([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>/g;
  
  return str.replace(tagPattern, (match, tagName, attrs) => {
    const lowerTag = tagName.toLowerCase();
    
    if (!allowedTags.includes(lowerTag)) {
      return '';
    }
    
    const allowedAttrs = allowedAttributes[lowerTag] || [];
    const sanitizedAttrs = sanitizeAttributes(attrs, allowedAttrs);
    
    if (match.startsWith('</')) {
      return `</${lowerTag}>`;
    }
    
    return sanitizedAttrs ? `<${lowerTag} ${sanitizedAttrs}>` : `<${lowerTag}>`;
  });
}

function sanitizeAttributes(attrs: string, allowed: string[]): string {
  if (allowed.length === 0 || !attrs.trim()) {
    return '';
  }
  
  const attrPattern = /([a-zA-Z][a-zA-Z0-9-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*))/g;
  const sanitized: string[] = [];
  
  let match;
  while ((match = attrPattern.exec(attrs)) !== null) {
    const [, name, doubleQuoted, singleQuoted, unquoted] = match;
    const value = doubleQuoted ?? singleQuoted ?? unquoted ?? '';
    
    if (allowed.includes(name.toLowerCase())) {
      const safeValue = escapeHtml(value);
      sanitized.push(`${name}="${safeValue}"`);
    }
  }
  
  return sanitized.join(' ');
}

export function detectSqlInjection(str: string): boolean {
  for (const pattern of SQL_PATTERNS) {
    if (pattern.test(str)) {
      return true;
    }
  }
  return false;
}

export function detectXss(str: string): boolean {
  for (const pattern of XSS_PATTERNS) {
    if (pattern.test(str)) {
      return true;
    }
  }
  return false;
}

export function sanitizeString(str: string, options: SanitizerOptions = DEFAULT_OPTIONS): string {
  let result = str;
  
  if (options.trimWhitespace) {
    result = result.trim();
  }
  
  if (options.normalizeWhitespace) {
    result = result.replace(/\s+/g, ' ');
  }
  
  if (options.stripHtml) {
    result = stripHtml(result);
  } else if (options.escapeHtml) {
    result = escapeHtml(result);
  }
  
  if (options.maxLength && result.length > options.maxLength) {
    result = result.slice(0, options.maxLength);
  }
  
  return result;
}

export function sanitizeObject<T extends Record<string, unknown>>(
  obj: T,
  options: SanitizerOptions = DEFAULT_OPTIONS
): T {
  const result: Record<string, unknown> = {};
  
  for (const [key, value] of Object.entries(obj)) {
    if (typeof value === 'string') {
      result[key] = sanitizeString(value, options);
    } else if (Array.isArray(value)) {
      result[key] = value.map((item) => 
        typeof item === 'string' ? sanitizeString(item, options) : item
      );
    } else if (value && typeof value === 'object') {
      result[key] = sanitizeObject(value as Record<string, unknown>, options);
    } else {
      result[key] = value;
    }
  }
  
  return result as T;
}

export class SanitizationPipe {
  private options: SanitizerOptions;

  constructor(options: SanitizerOptions = DEFAULT_OPTIONS) {
    this.options = options;
  }

  transform(value: unknown): unknown {
    if (typeof value === 'string') {
      return sanitizeString(value, this.options);
    }
    
    if (Array.isArray(value)) {
      return value.map((item) => this.transform(item));
    }
    
    if (value && typeof value === 'object') {
      return sanitizeObject(value as Record<string, unknown>, this.options);
    }
    
    return value;
  }
}

export class XssPipe {
  transform(value: unknown): unknown {
    if (typeof value === 'string') {
      if (detectXss(value)) {
        throw new BadRequestException('XSS attack detected');
      }
      return escapeHtml(value);
    }
    
    if (Array.isArray(value)) {
      return value.map((item) => this.transform(item));
    }
    
    if (value && typeof value === 'object') {
      const result: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) {
        result[k] = this.transform(v);
      }
      return result;
    }
    
    return value;
  }
}

export class SqlInjectionPipe {
  transform(value: unknown): unknown {
    if (typeof value === 'string') {
      if (detectSqlInjection(value)) {
        throw new BadRequestException('SQL injection attempt detected');
      }
      return value;
    }
    
    if (Array.isArray(value)) {
      return value.map((item) => this.transform(item));
    }
    
    if (value && typeof value === 'object') {
      const result: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) {
        result[k] = this.transform(v);
      }
      return result;
    }
    
    return value;
  }
}
