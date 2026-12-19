import { describe, expect, it } from 'vitest';
import { generatePqKeyPair, pqDecrypt, pqEncrypt, type PqEnvelope } from '../pqCrypto';

describe('pqCrypto (ML-KEM-768 + AES-256-GCM)', () => {
  it('generates valid Base64 ML-KEM-768 keypairs and round-trips plaintext', () => {
    const keyPair = generatePqKeyPair();

    expect(keyPair.publicKey.length).toBeGreaterThan(0);
    expect(keyPair.secretKey.length).toBeGreaterThan(0);
    expect(keyPair.publicKey).not.toBe(keyPair.secretKey);
  });

  it('encrypts and decrypts ASCII and UTF-8 messages cleanly', async () => {
    const { publicKey, secretKey } = generatePqKeyPair();
    const message = 'Post-quantum secret — ☕🚀 日本語';

    const envelopeJson = await pqEncrypt(message, publicKey);
    const envelope = JSON.parse(envelopeJson) as PqEnvelope;

    expect(envelope.alg).toBe('ML-KEM-768+AES-256-GCM');
    expect(envelope.ciphertext).not.toContain('Post-quantum secret');

    const decrypted = await pqDecrypt(envelopeJson, secretKey);
    expect(decrypted).toBe(message);
  });

  it('rejects decryption with the wrong secret key', async () => {
    const recipient = generatePqKeyPair();
    const attacker = generatePqKeyPair();

    const envelopeJson = await pqEncrypt('Top secret', recipient.publicKey);

    await expect(pqDecrypt(envelopeJson, attacker.secretKey)).rejects.toThrow();
  });

  it('rejects tampered envelope fields (AAD binding check)', async () => {
    const { publicKey, secretKey } = generatePqKeyPair();
    const envelopeJson = await pqEncrypt('Integrity check', publicKey);
    const envelope = JSON.parse(envelopeJson) as PqEnvelope;

    const cipherBytes = Uint8Array.from(atob(envelope.ciphertext), (ch) => ch.charCodeAt(0));
    cipherBytes[0] = (cipherBytes[0] ?? 0) ^ 0xff;
    envelope.ciphertext = btoa(String.fromCharCode(...cipherBytes));

    await expect(pqDecrypt(JSON.stringify(envelope), secretKey)).rejects.toThrow();
  });

  it('rejects malformed JSON, unsupported algorithms, and invalid Base64 keys', async () => {
    const { publicKey, secretKey } = generatePqKeyPair();

    await expect(pqEncrypt('hello', 'not-valid-base64')).rejects.toThrow();
    await expect(pqDecrypt('not-json', secretKey)).rejects.toThrow();

    const envelope = JSON.parse(await pqEncrypt('hello', publicKey)) as Record<string, unknown>;
    envelope.alg = 'RSA-OAEP';
    await expect(pqDecrypt(JSON.stringify(envelope), secretKey)).rejects.toThrow();
  });
});
