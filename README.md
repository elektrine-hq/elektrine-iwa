# elektrine-iwa

Signed Isolated Web App (`.swbn`) client and builder for [Elektrine](https://elektrine.com).

The bundle packs a standalone Svelte 5 + Vite 8 application with zero external
URLs and zero inline scripts, signed with WICG Integrity Block v2 (Ed25519) so
Chromium installs it under a cryptographically pinned `isolated-app://` origin.

## What's inside

- `iwa/` — Isolated Web App shell (`IwaApp.svelte`, `direct_sockets.js`, `manifest.webmanifest`, tests)
- `js/` — Client-side AMD SEV-SNP attestation verification, RFC 9458 OHTTP, OPFS oblivious container, Trusted Types, and WebTransport helpers
- `vendor/elektrine_wasm/` — Bundled `elektrine-wasm` enclave (source in [elektrine-hq/elektrine-suite](https://github.com/elektrine-hq/elektrine-suite))
- `scripts/build_iwa.mjs` — Pure-Node Web Bundle (`b2`) encoder, Integrity Block v2 signer, and offline `.swbn` verifier

## Build and test

Requires Node.js 24+.

```sh
npm install
npm test
npm run build
```

Outputs are written to `out/`:

- `out/elektrine.swbn` — Signed Web Bundle
- `out/elektrine.swbn.sha256` — SHA-256 digest
- `out/update_manifest.json` — Chromium IWA update manifest
- `out/release-metadata.json` — Bundle ID, origin, version, and digests

By default, local builds generate a development key at `out/.dev-key.pem`. To
sign with a persistent Ed25519 key:

```sh
ELEKTRINE_IWA_SIGNING_KEY=/path/to/ed25519.pem npm run build
```

## Verify an official download

Download `elektrine.swbn` and verify it offline against Elektrine's pinned
offline Ed25519 release public key (`JjJS/1LA41G/DAdQ7gpK64WeK1IZC6yhKPu3P+0kQZk=`,
matching `apps/elektrine/priv/security/signing_keys.json` and `nerve-extension` —
do not rely on fetching `release-key.pub` from the same server as the bundle):

```sh
curl -fsSLO https://elektrine.com/iwa/elektrine.swbn
node scripts/build_iwa.mjs --verify elektrine.swbn --pubkey JjJS/1LA41G/DAdQ7gpK64WeK1IZC6yhKPu3P+0kQZk=
```

## Install in Chromium

1. Open `chrome://flags/#enable-isolated-web-apps` and enable **Isolated Web Apps** (and **Isolated Web App Dev Mode** for manual `.swbn` installs), then relaunch.
2. Open `chrome://web-app-internals`.
3. Under **Install IWA from Signed Web Bundle**, choose `elektrine.swbn`.

## License

Apache-2.0. See [LICENSE](LICENSE).
