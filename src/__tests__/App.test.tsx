import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import type * as pqCrypto from '../lib/pqCrypto';

const { mockGeneratePqKeyPair, mockPqEncrypt, mockPqDecrypt } = vi.hoisted(() => ({
  mockGeneratePqKeyPair: vi.fn(() => ({
    publicKey: 'mock-public-key',
    secretKey: 'mock-secret-key',
  })),
  mockPqEncrypt: vi.fn(async (plaintext: string) =>
    JSON.stringify(
      {
        alg: 'ML-KEM-768+AES-256-GCM',
        kemCiphertext: 'mock-kem',
        iv: 'mock-iv',
        ciphertext: `enc:${plaintext}`,
      },
      null,
      2,
    ),
  ),
  mockPqDecrypt: vi.fn(async () => 'decrypted-secret'),
}));

vi.mock('../lib/pqCrypto', async () => {
  const actual = await vi.importActual<typeof pqCrypto>('../lib/pqCrypto');
  return {
    ...actual,
    generatePqKeyPair: mockGeneratePqKeyPair,
    pqEncrypt: mockPqEncrypt,
    pqDecrypt: mockPqDecrypt,
  };
});

describe('App', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  it('renders initial prompt, title, and disabled encrypt action', () => {
    render(<App />);

    expect(screen.getByRole('heading', { name: 'mlkem-web' })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(
      /Click Generate Keypair to create a local ML-KEM-768 keypair in memory/i,
    );
    expect(screen.getByRole('button', { name: 'Encrypt Envelope' })).toBeDisabled();
  });

  it('generates a keypair, encrypts plaintext, and clears sensitive state', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Generate Keypair' }));

    const publicKeyArea = screen.getByRole('textbox', {
      name: /Public Key/i,
    }) as HTMLTextAreaElement;
    const secretKeyArea = screen.getByRole('textbox', {
      name: /Secret Key/i,
    }) as HTMLTextAreaElement;

    expect(publicKeyArea.value).toBe('mock-public-key');
    expect(secretKeyArea.value).toBe('mock-secret-key');

    const plaintextArea = screen.getByRole('textbox', {
      name: /Plaintext Message/i,
    }) as HTMLTextAreaElement;
    fireEvent.change(plaintextArea, { target: { value: 'hello quantum' } });

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt Envelope' }));

    const envelopeArea = screen.getByRole('textbox', {
      name: /Encrypted Envelope \(JSON\)/i,
    }) as HTMLTextAreaElement;

    await waitFor(() => {
      expect(envelopeArea.value).toContain('ML-KEM-768+AES-256-GCM');
    });

    fireEvent.click(screen.getByRole('button', { name: 'Clear State' }));

    expect(publicKeyArea.value).toBe('');
    expect(secretKeyArea.value).toBe('');
    expect(plaintextArea.value).toBe('');
    expect(envelopeArea.value).toBe('');
    expect(screen.getByRole('status')).toHaveTextContent(/State cleared\./i);
  });

  it('switches to Decrypt mode and decrypts an envelope', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt' }));

    const secretKeyArea = screen.getByRole('textbox', { name: /Secret Key/i });
    const envelopeArea = screen.getByRole('textbox', { name: /Encrypted Envelope \(JSON\)/i });

    fireEvent.change(secretKeyArea, { target: { value: 'mock-secret-key' } });
    fireEvent.change(envelopeArea, {
      target: { value: '{"alg":"ML-KEM-768+AES-256-GCM"}' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt Envelope' }));

    await waitFor(() => {
      expect(screen.getByText('decrypted-secret')).toBeInTheDocument();
    });
  });

  it('displays an alert when decryption fails', async () => {
    mockPqDecrypt.mockRejectedValueOnce(new Error('Authentication tag mismatch'));
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt' }));
    fireEvent.change(screen.getByRole('textbox', { name: /Secret Key/i }), {
      target: { value: 'wrong-key' },
    });
    fireEvent.change(screen.getByRole('textbox', { name: /Encrypted Envelope \(JSON\)/i }), {
      target: { value: '{"alg":"ML-KEM-768+AES-256-GCM"}' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt Envelope' }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Authentication tag mismatch');
    });
  });

  it('formats valid envelope JSON on blur', () => {
    render(<App />);

    const envelopeArea = screen.getByRole('textbox', {
      name: /Encrypted Envelope \(JSON\)/i,
    }) as HTMLTextAreaElement;

    const compact = JSON.stringify({
      alg: 'ML-KEM-768+AES-256-GCM',
      kemCiphertext: 'a',
      iv: 'b',
      ciphertext: 'c',
    });

    fireEvent.change(envelopeArea, { target: { value: compact } });
    fireEvent.blur(envelopeArea);

    expect(envelopeArea.value).toContain('\n  "alg": "ML-KEM-768+AES-256-GCM"');
  });
});
