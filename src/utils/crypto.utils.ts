export type HashAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512';

export class CryptoUtils {
  async randomBytes(length: number): Promise<string> {
    const bytes = new Uint8Array(length);
    crypto.getRandomValues(bytes);
    return this.bytesToHex(bytes);
  }

  async randomUUID(): Promise<string> {
    return crypto.randomUUID();
  }

  async hash(data: string, algorithm: HashAlgorithm = 'SHA-256'): Promise<string> {
    const encoder = new TextEncoder();
    const dataBuffer = encoder.encode(data);
    const hashBuffer = await crypto.subtle.digest(algorithm, dataBuffer);
    return this.bytesToHex(new Uint8Array(hashBuffer));
  }

  async hmac(
    key: string,
    data: string,
    algorithm: HashAlgorithm = 'SHA-256'
  ): Promise<string> {
    const encoder = new TextEncoder();
    const keyData = encoder.encode(key);
    
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyData,
      { name: 'HMAC', hash: algorithm },
      false,
      ['sign']
    );

    const dataBuffer = encoder.encode(data);
    const signature = await crypto.subtle.sign('HMAC', cryptoKey, dataBuffer);
    
    return this.bytesToHex(new Uint8Array(signature));
  }

  async verifyHmac(
    key: string,
    data: string,
    signature: string,
    algorithm: HashAlgorithm = 'SHA-256'
  ): Promise<boolean> {
    const expectedSignature = await this.hmac(key, data, algorithm);
    return this.timingSafeEqual(signature, expectedSignature);
  }

  timingSafeEqual(a: string, b: string): boolean {
    if (a.length !== b.length) {
      return false;
    }

    let result = 0;
    for (let i = 0; i < a.length; i++) {
      result |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return result === 0;
  }

  async encrypt(
    plaintext: string,
    key: string,
    algorithm: 'AES-GCM' | 'AES-CBC' = 'AES-GCM'
  ): Promise<{ ciphertext: string; iv: string; tag?: string }> {
    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    
    const keyHash = await crypto.subtle.digest('SHA-256', encoder.encode(key));
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyHash,
      { name: algorithm },
      false,
      ['encrypt']
    );

    const encrypted = await crypto.subtle.encrypt(
      { name: algorithm, iv },
      cryptoKey,
      encoder.encode(plaintext)
    );

    return {
      ciphertext: this.bytesToHex(new Uint8Array(encrypted)),
      iv: this.bytesToHex(iv),
    };
  }

  async decrypt(
    ciphertext: string,
    key: string,
    iv: string,
    algorithm: 'AES-GCM' | 'AES-CBC' = 'AES-GCM'
  ): Promise<string> {
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    
    const keyHash = await crypto.subtle.digest('SHA-256', encoder.encode(key));
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyHash,
      { name: algorithm },
      false,
      ['decrypt']
    );

    const decrypted = await crypto.subtle.decrypt(
      { name: algorithm, iv: this.hexToBytes(iv) },
      cryptoKey,
      this.hexToBytes(ciphertext)
    );

    return decoder.decode(decrypted);
  }

  generateSecret(length: number = 32): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const bytes = new Uint8Array(length);
    crypto.getRandomValues(bytes);
    
    let result = '';
    for (let i = 0; i < length; i++) {
      result += chars[bytes[i] % chars.length];
    }
    return result;
  }

  private bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  private hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
    }
    return bytes;
  }

  base64Encode(data: string): string {
    return btoa(data);
  }

  base64Decode(data: string): string {
    return atob(data);
  }

  base64UrlEncode(data: string): string {
    return btoa(data)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  }

  base64UrlDecode(data: string): string {
    let base64 = data.replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4) {
      base64 += '=';
    }
    return atob(base64);
  }
}
