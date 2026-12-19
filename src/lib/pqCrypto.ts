import { ml_kem768 } from '@noble/post-quantum/ml-kem';

export interface PqKeyPair {
  publicKey: string; // Base64
  secretKey: string; // Base64
}

export interface PqEnvelope {
  alg: 'ML-KEM-768+AES-256-GCM';
  kemCiphertext: string; // Base64
  iv: string; // Base64
  ciphertext: string; // Base64
}

const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
const ML_KEM_768_SECRET_KEY_BYTES = 2400;
const ML_KEM_768_CIPHERTEXT_BYTES = 1088;
const AES_GCM_IV_BYTES = 12;
const BASE64_STRICT_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function toFreshArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function fromBase64(base64: string, label: string, expectedLength?: number): Uint8Array {
  const cleaned = base64.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 4 !== 0 || !BASE64_STRICT_RE.test(cleaned)) {
    throw new Error(`Invalid Base64 for ${label}.`);
  }

  const firstPad = cleaned.indexOf('=');
  if (firstPad !== -1) {
    const padding = cleaned.slice(firstPad);
    if (!/^={1,2}$/.test(padding) || cleaned.length - firstPad > 2) {
      throw new Error(`Invalid Base64 padding for ${label}.`);
    }
  }

  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }

  if (expectedLength !== undefined && bytes.byteLength !== expectedLength) {
    throw new Error(
      `Invalid ${label} length: expected ${expectedLength} bytes, got ${bytes.byteLength}.`,
    );
  }

  return bytes;
}

function buildEnvelopeAad(alg: PqEnvelope['alg'], kemCiphertext: Uint8Array): ArrayBuffer {
  const algBytes = new TextEncoder().encode(alg);
  const combined = new Uint8Array(algBytes.byteLength + 1 + kemCiphertext.byteLength);
  combined.set(algBytes, 0);
  combined[algBytes.byteLength] = 0;
  combined.set(kemCiphertext, algBytes.byteLength + 1);
  return combined.buffer;
}

async function importAesKey(sharedSecret: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    toFreshArrayBuffer(sharedSecret),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function parseEnvelope(envelopeJson: string): PqEnvelope {
  const parsed: unknown = JSON.parse(envelopeJson);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Envelope must be a JSON object.');
  }

  const candidate = parsed as Record<string, unknown>;
  if (candidate.alg !== 'ML-KEM-768+AES-256-GCM') {
    throw new Error('Unsupported envelope algorithm.');
  }
  if (
    typeof candidate.kemCiphertext !== 'string' ||
    typeof candidate.iv !== 'string' ||
    typeof candidate.ciphertext !== 'string'
  ) {
    throw new Error('Envelope is missing required Base64 fields.');
  }

  return {
    alg: 'ML-KEM-768+AES-256-GCM',
    kemCiphertext: candidate.kemCiphertext,
    iv: candidate.iv,
    ciphertext: candidate.ciphertext,
  };
}

/** Generate a new ML-KEM-768 (FIPS 203) keypair. */
export function generatePqKeyPair(): PqKeyPair {
  const { publicKey, secretKey } = ml_kem768.keygen();
  try {
    return {
      publicKey: toBase64(publicKey),
      secretKey: toBase64(secretKey),
    };
  } finally {
    publicKey.fill(0);
    secretKey.fill(0);
  }
}

/** Encrypt plaintext for a recipient's ML-KEM-768 public key. */
export async function pqEncrypt(plaintext: string, publicKeyB64: string): Promise<string> {
  const publicKey = fromBase64(publicKeyB64, 'public key', ML_KEM_768_PUBLIC_KEY_BYTES);
  const { cipherText: kemCiphertext, sharedSecret } = ml_kem768.encapsulate(publicKey);

  try {
    const aesKey = await importAesKey(sharedSecret);
    const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
    const encoded = new TextEncoder().encode(plaintext);
    const alg: PqEnvelope['alg'] = 'ML-KEM-768+AES-256-GCM';

    const encrypted = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toFreshArrayBuffer(iv),
        additionalData: buildEnvelopeAad(alg, kemCiphertext),
      },
      aesKey,
      toFreshArrayBuffer(encoded),
    );

    const envelope: PqEnvelope = {
      alg,
      kemCiphertext: toBase64(kemCiphertext),
      iv: toBase64(iv),
      ciphertext: toBase64(new Uint8Array(encrypted)),
    };

    return JSON.stringify(envelope, null, 2);
  } finally {
    publicKey.fill(0);
    kemCiphertext.fill(0);
    sharedSecret.fill(0);
  }
}

/** Decrypt a PqEnvelope JSON string using the recipient's ML-KEM-768 secret key. */
export async function pqDecrypt(envelopeJson: string, secretKeyB64: string): Promise<string> {
  const envelope = parseEnvelope(envelopeJson);
  const secretKey = fromBase64(secretKeyB64, 'secret key', ML_KEM_768_SECRET_KEY_BYTES);
  const kemCiphertext = fromBase64(
    envelope.kemCiphertext,
    'KEM ciphertext',
    ML_KEM_768_CIPHERTEXT_BYTES,
  );
  const sharedSecret = ml_kem768.decapsulate(kemCiphertext, secretKey);

  try {
    const aesKey = await importAesKey(sharedSecret);
    const iv = fromBase64(envelope.iv, 'IV', AES_GCM_IV_BYTES);
    const ciphertext = fromBase64(envelope.ciphertext, 'ciphertext');

    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toFreshArrayBuffer(iv),
        additionalData: buildEnvelopeAad(envelope.alg, kemCiphertext),
      },
      aesKey,
      toFreshArrayBuffer(ciphertext),
    );

    return new TextDecoder().decode(decrypted);
  } finally {
    secretKey.fill(0);
    kemCiphertext.fill(0);
    sharedSecret.fill(0);
  }
}
