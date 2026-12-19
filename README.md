# mlkem-web

Client-side post-quantum encryption and decryption in the browser using **ML-KEM-768** and **AES-256-GCM**. Runs 100% locally with zero backend.

**Live Demo:** [https://jaganganesh.github.io/mlkem-web/](https://jaganganesh.github.io/mlkem-web/)

---

## Features

- **Post-Quantum Key Encapsulation:** Generates ML-KEM-768 keypairs locally in memory using `@noble/post-quantum` (Base64-encoded public and secret keys).
- **Authenticated Symmetric Encryption:** Encapsulates a shared secret with ML-KEM-768 and encrypts messages using the native Web Crypto API (`AES-256-GCM`) with Additional Authenticated Data (AAD).
- **JSON Envelope Workflow:** Outputs self-contained encrypted JSON envelopes (`ML-KEM-768+AES-256-GCM`) with automatic pretty-formatting on blur.
- **Zero-Backend Privacy:** All key generation, encryption, and decryption happen strictly in browser memory. Includes a one-click **Clear State** action to wipe keys, plaintext, and envelopes from the UI.
- **Responsive UI:** Built with React, TypeScript, and Bootstrap 5 with light/dark mode support.

---

## How It Works

1. **Key Generation:** Click **Generate Keypair** to create an ML-KEM-768 public/secret keypair in memory. Share the Base64 public key; keep the secret key private.
2. **Encryption (Hybrid KEM + AEAD):**
   - Encapsulates a fresh shared secret against the recipient's ML-KEM-768 public key.
   - Encrypts the UTF-8 plaintext with **AES-256-GCM** using a random IV and AAD binding.
   - Outputs a portable JSON envelope:
     ```json
     {
       "alg": "ML-KEM-768+AES-256-GCM",
       "kemCiphertext": "...",
       "iv": "...",
       "ciphertext": "..."
     }
     ```
3. **Decryption:** Switch to **Decrypt** mode, paste the recipient's Base64 secret key and the JSON envelope, and click **Decrypt Envelope** to decapsulate the shared secret and verify/decrypt the payload.

---

## Tech Stack

- **UI & Build:** React, TypeScript, Vite, Bootstrap 5
- **Cryptography:** `@noble/post-quantum` (ML-KEM-768), Web Crypto API (`crypto.subtle` AES-256-GCM)
- **Testing:** Vitest, React Testing Library
- **Tooling & CI:** Prettier, Oxlint, Husky + `lint-staged`, GitHub Actions (GitHub Pages)

---

## Local Development

**Prerequisites:** Node.js (v26 recommended to match CI lockfile resolution) and `npm`.

```bash
git clone https://github.com/jaganganesh/mlkem-web.git
cd mlkem-web
npm ci
npm run dev
```

### Scripts

| Command          | Description                             |
| :--------------- | :-------------------------------------- |
| `npm run dev`    | Start the local Vite development server |
| `npm run build`  | Build production assets into `dist/`    |
| `npm run test`   | Run unit and component tests via Vitest |
| `npm run lint`   | Lint source files with Oxlint           |
| `npm run format` | Format codebase with Prettier           |

---

## Security Notice

This project is a TypeScript / Web Crypto educational and demonstration workspace. While it uses standard post-quantum (ML-KEM-768) and authenticated encryption (AES-256-GCM) primitives, **verify against independently audited builds and threat models before using in high-assurance or production environments.**

- Keys and plaintext exist in browser memory only during your active session and are never transmitted to any server.
- Browser extensions, compromised devices, or clipboard managers can still inspect values pasted into web forms.

---

## Contributing & Support

- Found a bug or want to improve the UI or test coverage? Open an issue or submit a pull request against `develop`.
- Support ongoing open-source work via [GitHub Sponsors](https://github.com/sponsors/jaganganesh).

## License

See the [LICENSE](./LICENSE) file for details.
