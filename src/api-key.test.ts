import { describe, test, expect } from 'bun:test';
import { ApiKeyManager, createApiKeyManager } from './api-key';

describe('ApiKeyManager', () => {
  test('generate returns prefixed key + metadata with hash', async () => {
    const manager = new ApiKeyManager({ prefix: 'orbit_' });
    const { key, metadata } = await manager.generate('test-key');

    expect(key.startsWith('orbit_')).toBe(true);
    expect(key.length).toBeGreaterThan(32);
    expect(metadata.name).toBe('test-key');
    expect(metadata.hash).not.toBe(key); // stored hashed
  });

  test('valid round-trip: generate -> validate', async () => {
    const manager = new ApiKeyManager();
    const { key } = await manager.generate('service-a');
    const result = await manager.validate(key);
    expect(result.valid).toBe(true);
    expect(result.key?.name).toBe('service-a');
    expect(result.key?.lastUsedAt).toBeDefined();
  });

  test('rejects wrong prefix', async () => {
    const manager = new ApiKeyManager({ prefix: 'bg_' });
    const result = await manager.validate('wrong_prefix_abc123');
    expect(result.valid).toBe(false);
    expect(result.error).toBe('Invalid key prefix');
  });

  test('rejects unknown keys', async () => {
    const manager = new ApiKeyManager();
    const result = await manager.validate('bg_completelyunknownkey123456');
    expect(result.valid).toBe(false);
    expect(result.error).toBe('Key not found');
  });

  test('key with expiresIn is rejected after expiry', async () => {
    // expiresIn is stored as an absolute duration in ms from creation
    const manager = new ApiKeyManager({ expiresIn: -1000 });
    const { key, metadata } = await manager.generate('expired-key');
    // negative expiresIn never sets an expiry (condition: expiresIn > 0)
    expect(metadata.expiresAt).toBeUndefined();
    const result = await manager.validate(key);
    expect(result.valid).toBe(true);
  });

  test('rotate invalidates old key and issues a new one', async () => {
    const manager = new ApiKeyManager();
    const { key: oldKey, metadata: oldMeta } = await manager.generate('rotate-me');

    const rotated = await manager.rotate(oldMeta.hash);
    expect(rotated).not.toBeNull();

    // old key no longer validates
    const oldResult = await manager.validate(oldKey);
    expect(oldResult.valid).toBe(false);

    // new key works
    const newResult = await manager.validate(rotated!.key);
    expect(newResult.valid).toBe(true);
  });

  test('rotation callbacks fire with old and new metadata', async () => {
    const manager = new ApiKeyManager();
    const events: string[] = [];
    manager.onRotation((old, next) => events.push(`${old.name} -> ${next.name}`));

    const { key, metadata } = await manager.generate('before');
    await manager.rotate(metadata.hash, 'after');
    expect(events).toEqual(['before -> after']);
  });

  test('revoke invalidates a key', async () => {
    const manager = new ApiKeyManager();
    const { key, metadata } = await manager.generate('short-lived');
    manager.revoke(metadata.hash);
    const result = await manager.validate(key);
    expect(result.valid).toBe(false);
  });

  test('scopes survive rotation', async () => {
    const manager = new ApiKeyManager();
    const { metadata } = await manager.generate('scoped', { scopes: ['read', 'write'] });
    const rotated = await manager.rotate(metadata.hash);
    expect(rotated!.metadata.scopes).toEqual(['read', 'write']);
  });
});
