import { useMemo, useState, type ChangeEvent } from 'react';
import { generatePqKeyPair, pqDecrypt, pqEncrypt, type PqEnvelope } from './lib/pqCrypto';
import './App.css';

type Mode = 'encrypt' | 'decrypt';

const INITIAL_STATUS_MESSAGE =
  'Click Generate Keypair to create a local ML-KEM-768 keypair in memory.';

function formatEnvelopePreview(raw: string): string {
  try {
    const parsed = JSON.parse(raw) as PqEnvelope;
    return JSON.stringify(parsed, null, 2);
  } catch {
    return raw;
  }
}

export default function App() {
  const [mode, setMode] = useState<Mode>('encrypt');
  const [publicKey, setPublicKey] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [plaintext, setPlaintext] = useState('');
  const [envelopeInput, setEnvelopeInput] = useState('');
  const [decryptedOutput, setDecryptedOutput] = useState('');
  const [statusMessage, setStatusMessage] = useState(INITIAL_STATUS_MESSAGE);
  const [errorMessage, setErrorMessage] = useState('');
  const [isBusy, setIsBusy] = useState(false);

  const canEncrypt = useMemo(
    () => !isBusy && publicKey.trim().length > 0 && plaintext.length > 0,
    [isBusy, plaintext.length, publicKey],
  );

  const canDecrypt = useMemo(
    () => !isBusy && secretKey.trim().length > 0 && envelopeInput.trim().length > 0,
    [envelopeInput, isBusy, secretKey],
  );

  const handleGenerateKeyPair = () => {
    setErrorMessage('');
    setStatusMessage('');
    try {
      const keyPair = generatePqKeyPair();
      setPublicKey(keyPair.publicKey);
      setSecretKey(keyPair.secretKey);
      setStatusMessage('Generated a fresh ML-KEM-768 keypair locally in memory.');
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Failed to generate keypair.');
    }
  };

  const handleEncrypt = async () => {
    setErrorMessage('');
    setStatusMessage('');
    setIsBusy(true);
    try {
      const envelope = await pqEncrypt(plaintext, publicKey);
      setEnvelopeInput(envelope);
      setDecryptedOutput('');
      setStatusMessage('Encrypted with ML-KEM-768 + AES-256-GCM (AAD-bound).');
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Encryption failed.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleDecrypt = async () => {
    setErrorMessage('');
    setStatusMessage('');
    setIsBusy(true);
    try {
      const decrypted = await pqDecrypt(envelopeInput, secretKey);
      setDecryptedOutput(decrypted);
      setStatusMessage('Decrypted and verified envelope integrity.');
    } catch (error) {
      setErrorMessage(
        error instanceof Error
          ? error.message
          : 'Decryption failed. Verify the secret key and envelope.',
      );
    } finally {
      setIsBusy(false);
    }
  };

  const handleClearSensitiveState = () => {
    setPublicKey('');
    setSecretKey('');
    setPlaintext('');
    setEnvelopeInput('');
    setDecryptedOutput('');
    setErrorMessage('');
    setStatusMessage('State cleared. Click Generate Keypair to create a local ML-KEM-768 keypair.');
  };

  const handleEnvelopeChange = (event: ChangeEvent<HTMLTextAreaElement>) => {
    setEnvelopeInput(event.target.value);
  };

  return (
    <main className="pq-shell container py-4">
      <header className="pq-header row g-3 align-items-start">
        <div className="col-12 col-lg-7">
          <h1 className="mb-1">mlkem-web</h1>
          <p className="pq-subtitle">
            Client-side post-quantum encryption & decryption (ML-KEM-768 + AES-256-GCM). Runs
            locally with zero backend.
          </p>
        </div>
        <div className="pq-actions col-12 col-lg-5 d-flex flex-wrap gap-2 justify-content-lg-end">
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleGenerateKeyPair}
            disabled={isBusy}
          >
            Generate Keypair
          </button>
          <button
            type="button"
            className="btn btn-outline-secondary"
            onClick={handleClearSensitiveState}
            disabled={isBusy}
          >
            Clear State
          </button>
        </div>
      </header>

      <nav className="pq-tabs row mt-3" aria-label="Operation mode">
        <div className="col-12">
          <div className="btn-group" role="group" aria-label="Encrypt or Decrypt mode">
            <button
              type="button"
              className={`btn ${mode === 'encrypt' ? 'btn-primary' : 'btn-outline-primary'}`}
              aria-pressed={mode === 'encrypt'}
              onClick={() => {
                setMode('encrypt');
                setErrorMessage('');
              }}
            >
              Encrypt
            </button>
            <button
              type="button"
              className={`btn ${mode === 'decrypt' ? 'btn-primary' : 'btn-outline-primary'}`}
              aria-pressed={mode === 'decrypt'}
              onClick={() => {
                setMode('decrypt');
                setErrorMessage('');
              }}
            >
              Decrypt
            </button>
          </div>
        </div>
      </nav>

      <div className="row mt-2">
        <div className="col-12 pq-feedback">
          {errorMessage ? (
            <p className="pq-error alert alert-danger mb-0 py-2" role="alert">
              {errorMessage}
            </p>
          ) : (
            <p className="pq-status alert alert-secondary mb-0 py-2" role="status">
              {statusMessage}
            </p>
          )}
        </div>
      </div>

      <section className="pq-grid row g-3 mt-2" aria-label="Key material">
        <div className="col-12 col-md-6">
          <label className="pq-field form-label w-100 mb-0">
            <span>Public Key (Base64, shareable)</span>
            <textarea
              className="form-control mt-1"
              rows={3}
              value={publicKey}
              onChange={(event) => setPublicKey(event.target.value)}
              placeholder="Paste recipient ML-KEM-768 public key or click Generate Keypair..."
            />
          </label>
        </div>

        <div className="col-12 col-md-6">
          <label className="pq-field form-label w-100 mb-0">
            <span>Secret Key (Base64, keep private)</span>
            <textarea
              className="form-control mt-1"
              rows={3}
              value={secretKey}
              onChange={(event) => setSecretKey(event.target.value)}
              placeholder="Paste recipient ML-KEM-768 secret key..."
            />
          </label>
        </div>
      </section>

      {mode === 'encrypt' ? (
        <section className="pq-section row g-2 mt-3" aria-label="Encrypt message">
          <div className="col-12">
            <label className="pq-field form-label w-100 mb-0">
              <span>Plaintext Message</span>
              <textarea
                className="form-control mt-1"
                rows={4}
                value={plaintext}
                onChange={(event) => setPlaintext(event.target.value)}
                placeholder="Enter message to encrypt..."
              />
            </label>
          </div>
          <div className="col-12 col-sm-auto mt-2">
            <button
              type="button"
              className="btn btn-success w-100"
              onClick={handleEncrypt}
              disabled={!canEncrypt}
            >
              {isBusy ? 'Encrypting...' : 'Encrypt Envelope'}
            </button>
          </div>
        </section>
      ) : (
        <section className="pq-section row g-2 mt-3" aria-label="Decrypt envelope">
          <div className="col-12 col-sm-auto">
            <button
              type="button"
              className="btn btn-success w-100"
              onClick={handleDecrypt}
              disabled={!canDecrypt}
            >
              {isBusy ? 'Decrypting...' : 'Decrypt Envelope'}
            </button>
          </div>
          {decryptedOutput && (
            <div className="col-12">
              <div className="pq-output card card-body mt-2">
                <strong>Decrypted Plaintext</strong>
                <pre className="mb-0 mt-2">{decryptedOutput}</pre>
              </div>
            </div>
          )}
        </section>
      )}

      <section className="pq-section row mt-3" aria-label="Encrypted envelope JSON">
        <div className="col-12">
          <label className="pq-field form-label w-100 mb-0">
            <span>Encrypted Envelope (JSON)</span>
            <textarea
              className="form-control mt-1"
              rows={8}
              value={envelopeInput}
              onChange={handleEnvelopeChange}
              onBlur={() => setEnvelopeInput((prev) => formatEnvelopePreview(prev))}
              placeholder='{"alg":"ML-KEM-768+AES-256-GCM",...}'
            />
          </label>
        </div>
      </section>

      <footer className="pq-footer row g-2 align-items-center justify-content-between mt-4 pt-3">
        <div className="col-12 col-md-auto">
          <span>
            TypeScript / Web Crypto demo — verify against audited builds for high-assurance use.
          </span>
        </div>
        <div className="col-12 col-md-auto">
          <a
            className="btn btn-link p-0"
            href="https://github.com/jaganganesh/mlkem-web"
            target="_blank"
            rel="noopener noreferrer"
          >
            GitHub Repository
          </a>
        </div>
      </footer>
    </main>
  );
}
