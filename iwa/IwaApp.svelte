<script>
  import { onMount } from "svelte";
  import {
    extractWebBundleIdFromOrigin,
    getDirectSocketsCapabilities,
    selectTransportStrategy,
  } from "./direct_sockets.js";
  import {
    createOhttpFetch,
    parseOhttpKeyConfigList,
  } from "../js/hooks/ohttp_client.js";
  import {
    BLOCK_SIZE,
    CONTAINER_FILENAME,
    DEFAULT_CONTAINER_SIZE,
    getContainerPreference,
    hasOpfsObliviousSupport,
  } from "../js/opfs_oblivious_container.js";
  import initElektrineWasm, {
    init_enclave as initWasmEnclave,
  } from "../vendor/elektrine_wasm/elektrine_wasm.js";
  import elektrineWasmBgUrl from "../vendor/elektrine_wasm/elektrine_wasm_bg.wasm?url";

  const BUILD_BUNDLE_ID =
    typeof __IWA_WEB_BUNDLE_ID__ !== "undefined" ? __IWA_WEB_BUNDLE_ID__ : "";
  const BUILD_VERSION =
    typeof __IWA_VERSION__ !== "undefined" ? __IWA_VERSION__ : "1.0.0";

  let theme = $state("dark");
  let originUrl = $state("isolated-app://unverified/");
  let liveBundleId = $state(null);
  let capabilities = $state({
    tcp: false,
    udp: false,
    tcpServer: false,
    isolatedApp: false,
    crossOriginIsolated: false,
  });

  let activeBundleId = $derived(liveBundleId || BUILD_BUNDLE_ID || "pending-ed25519-sign");
  let originVerified = $derived(
    Boolean(
      capabilities.isolatedApp &&
        liveBundleId &&
        (!BUILD_BUNDLE_ID || liveBundleId === BUILD_BUNDLE_ID),
    ),
  );
  let transportStrategy = $derived(
    selectTransportStrategy({
      env: capabilities.udp ? { UDPSocket: globalThis.UDPSocket } : {},
      ohttpRelayUrl: "https://elektrine.com/api/ohttp",
    }),
  );

  // OHTTP gateway test state
  let ohttpGatewayConfigUrl = $state("https://elektrine.com/.well-known/ohttp-gateway");
  let ohttpRelayUrl = $state("https://elektrine.com/api/ohttp");
  let ohttpProbing = $state(false);
  let ohttpLog = $state("Ready. Fetch /.well-known/ohttp-gateway and verify an OHTTP /api/kt/head round-trip.");

  // WASM enclave + OPFS container state
  let wasmStatus = $state("standby");
  let wasmDetails = $state("elektrine-wasm bundled locally inside .swbn");
  let sharedArrayBufferReady = $state(false);
  let opfsSupported = $state(false);
  let opfsContainerPresent = $state(false);
  let opfsContainerBytes = $state(0);
  let opfsQuotaText = $state("checking...");
  let opfsPref = $state({
    enabled: false,
    sizeBytes: DEFAULT_CONTAINER_SIZE,
    hiddenEnabled: false,
  });

  function applyTheme(nextTheme) {
    theme = nextTheme;
    if (typeof document !== "undefined") {
      document.documentElement.dataset.theme = nextTheme;
    }
  }

  function toggleTheme() {
    applyTheme(theme === "dark" ? "light" : "dark");
  }

  function refreshCapabilities() {
    capabilities = getDirectSocketsCapabilities(globalThis);
    originUrl =
      typeof globalThis.location !== "undefined" ? globalThis.location.origin : "node-ssr";
    liveBundleId = extractWebBundleIdFromOrigin(globalThis.location);
    sharedArrayBufferReady = typeof globalThis.SharedArrayBuffer === "function";
  }

  function formatMiB(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 MiB";
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  }

  async function refreshOpfsStatus() {
    opfsSupported = hasOpfsObliviousSupport();
    opfsPref = getContainerPreference();

    if (!opfsSupported) {
      opfsQuotaText = "OPFS unavailable in this context";
      return;
    }

    try {
      const estimate = await globalThis.navigator?.storage?.estimate?.();
      if (estimate) {
        opfsQuotaText = `${formatMiB(estimate.usage || 0)} used / ${formatMiB(estimate.quota || 0)} quota`;
      } else {
        opfsQuotaText = "OPFS ready (quota estimate unsupported)";
      }

      const root = await globalThis.navigator?.storage?.getDirectory?.();
      if (root) {
        try {
          const handle = await root.getFileHandle(CONTAINER_FILENAME, { create: false });
          const file = await handle.getFile();
          opfsContainerPresent = true;
          opfsContainerBytes = file.size;
        } catch {
          opfsContainerPresent = false;
          opfsContainerBytes = 0;
        }
      }
    } catch (err) {
      opfsQuotaText = `OPFS probe error: ${err?.message || err}`;
    }
  }

  async function bootLocalWasmEnclave() {
    if (typeof WebAssembly !== "object") {
      wasmStatus = "unsupported";
      wasmDetails = "WebAssembly runtime unavailable";
      return;
    }
    wasmStatus = "booting";
    wasmDetails = "Instantiating local elektrine_wasm_bg.wasm...";
    try {
      const exports = await initElektrineWasm({ module_or_path: elektrineWasmBgUrl });
      initWasmEnclave();
      const memBytes = exports?.memory?.buffer?.byteLength || 0;
      wasmStatus = "ready";
      wasmDetails = `Enclave initialized (${formatMiB(memBytes)} linear RAM, zero external fetch)`;
    } catch (err) {
      wasmStatus = "error";
      wasmDetails = `Enclave init failed: ${err?.message || err}`;
    }
  }

  async function runOhttpGatewayTest() {
    ohttpProbing = true;
    const started = performance.now();
    try {
      const cfgUrl = ohttpGatewayConfigUrl.trim();
      const relay = ohttpRelayUrl.trim();
      const cfgRes = await fetch(cfgUrl, {
        method: "GET",
        credentials: "omit",
        headers: { accept: "application/ohttp-keys" },
      });
      if (!cfgRes.ok) {
        throw new Error(`KeyConfig HTTP ${cfgRes.status}`);
      }
      const cfgBytes = new Uint8Array(await cfgRes.arrayBuffer());
      const configs = parseOhttpKeyConfigList(cfgBytes);

      const ohttpFetch = createOhttpFetch({
        relayUrl: relay,
        gatewayConfigUrl: cfgUrl,
        authority: new URL(cfgUrl).host,
        fallbackDirect: false,
        frontPadding: false,
      });
      const ktRes = await ohttpFetch("/api/kt/head", { method: "GET" });
      if (!ktRes.ok) {
        throw new Error(`OHTTP /api/kt/head HTTP ${ktRes.status}`);
      }
      const head = await ktRes.json();
      const elapsed = Math.round(performance.now() - started);
      ohttpLog =
        `OHTTP GATEWAY VERIFIED in ${elapsed}ms\n` +
        `KeyConfigs parsed: ${configs.length} (keyId=${configs[0].keyId})\n` +
        `KT Head over OHTTP: size=${head.size}, timestamp=${head.timestamp}`;
    } catch (err) {
      const elapsed = Math.round(performance.now() - started);
      ohttpLog = `OHTTP gateway test failed after ${elapsed}ms:\n${err?.message || err}`;
    } finally {
      ohttpProbing = false;
    }
  }

  onMount(() => {
    if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: light)").matches) {
      applyTheme("light");
    } else {
      applyTheme("dark");
    }
    refreshCapabilities();
    refreshOpfsStatus();
  });
</script>

<main class="iwa-shell">
  <header class="iwa-topbar">
    <div class="iwa-brand">
      <img class="iwa-logo" src="/icon.svg" alt="Elektrine mark" />
      <div>
        <h1 class="iwa-title">Elektrine Isolated Web App</h1>
        <p class="iwa-subtitle">
          Signed Web Bundle v{BUILD_VERSION} &middot; OHTTP Gateway, Local WASM Enclave &amp; OPFS Container
        </p>
      </div>
    </div>
    <div class="iwa-actions">
      <span class={originVerified ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-warn"}>
        <span class="iwa-dot"></span>
        {originVerified ? "Verified isolated-app://" : "Preview Context"}
      </span>
      <button type="button" class="iwa-btn" onclick={toggleTheme}>
        Theme: {theme === "dark" ? "Dark" : "Light"}
      </button>
    </div>
  </header>

  <section class="iwa-grid">
    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">Bundle Identity &amp; Origin</h2>
        <span class={capabilities.isolatedApp ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-info"}>
          {capabilities.isolatedApp ? "IWA Origin" : "Standard Origin"}
        </span>
      </div>
      <div class="iwa-kv-list">
        <div class="iwa-kv">
          <span class="iwa-kv-label">Active Origin</span>
          <div class="iwa-kv-value">{originUrl}</div>
        </div>
        <div class="iwa-kv">
          <span class="iwa-kv-label">Ed25519 Web Bundle ID (RFC 4648 base32)</span>
          <div class="iwa-kv-value">{activeBundleId}</div>
        </div>
        <div class="iwa-kv">
          <span class="iwa-kv-label">Canonical IWA Origin</span>
          <div class="iwa-kv-value">isolated-app://{activeBundleId}/</div>
        </div>
      </div>
    </article>

    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">Environment &amp; Isolation Status</h2>
        <button type="button" class="iwa-btn iwa-btn-sm" onclick={refreshCapabilities}>
          Re-check
        </button>
      </div>
      <div class="iwa-badges">
        <span class={capabilities.isolatedApp ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-warn"}>
          <span class="iwa-dot"></span>
          isolated-app: {capabilities.isolatedApp ? "YES" : "NO"}
        </span>
        <span class={capabilities.crossOriginIsolated ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-warn"}>
          <span class="iwa-dot"></span>
          crossOriginIsolated: {capabilities.crossOriginIsolated ? "ON" : "OFF"}
        </span>
        <span class={capabilities.tcp ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-err"}>
          <span class="iwa-dot"></span>
          TCPSocket: {capabilities.tcp ? "LIVE" : "N/A"}
        </span>
        <span class={capabilities.udp ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-err"}>
          <span class="iwa-dot"></span>
          UDPSocket: {capabilities.udp ? "LIVE" : "N/A"}
        </span>
        <span class={capabilities.tcpServer ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-err"}>
          <span class="iwa-dot"></span>
          TCPServerSocket: {capabilities.tcpServer ? "LIVE" : "N/A"}
        </span>
      </div>
      <div class="iwa-kv-list" style="margin-top: 12px;">
        <div class="iwa-kv">
          <span class="iwa-kv-label">Selected Transport Strategy</span>
          <div class="iwa-kv-value">{transportStrategy}</div>
        </div>
      </div>
    </article>
  </section>

  <section class="iwa-grid">
    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">OHTTP Gateway Test</h2>
        <span class="iwa-badge iwa-badge-info">RFC 9458</span>
      </div>
      <div class="iwa-field">
        <label for="ohttp-key-config-url">Gateway KeyConfig URL</label>
        <input
          id="ohttp-key-config-url"
          class="iwa-input"
          type="url"
          bind:value={ohttpGatewayConfigUrl}
        />
      </div>
      <div class="iwa-field">
        <label for="ohttp-relay-url">OHTTP Relay URL</label>
        <input
          id="ohttp-relay-url"
          class="iwa-input"
          type="url"
          bind:value={ohttpRelayUrl}
        />
      </div>
      <button type="button" class="iwa-btn iwa-btn-primary" disabled={ohttpProbing} onclick={runOhttpGatewayTest}>
        {ohttpProbing ? "Testing OHTTP Gateway..." : "Run OHTTP Gateway Test"}
      </button>
      <pre class="iwa-log">{ohttpLog}</pre>
    </article>

    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">OPFS Oblivious Container</h2>
        <span class={opfsSupported ? "iwa-badge iwa-badge-ok" : "iwa-badge iwa-badge-warn"}>
          {opfsSupported ? "OPFS Ready" : "Unavailable"}
        </span>
      </div>
      <div class="iwa-kv-list">
        <div class="iwa-kv">
          <span class="iwa-kv-label">Container File ({BLOCK_SIZE}B AES-256-GCM Blocks)</span>
          <div class="iwa-kv-value">
            {CONTAINER_FILENAME} &mdash;
            {opfsContainerPresent
              ? `Allocated (${formatMiB(opfsContainerBytes)})`
              : `Not initialized (default ${formatMiB(opfsPref.sizeBytes)})`}
          </div>
        </div>
        <div class="iwa-kv">
          <span class="iwa-kv-label">Isolated Origin Storage Quota</span>
          <div class="iwa-kv-value">{opfsQuotaText}</div>
        </div>
      </div>
      <div style="margin-top: 12px;">
        <button type="button" class="iwa-btn" onclick={refreshOpfsStatus}>
          Refresh OPFS Status
        </button>
      </div>
    </article>
  </section>

  <section class="iwa-grid">
    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">Local elektrine-wasm Enclave</h2>
        <span
          class={wasmStatus === "ready"
            ? "iwa-badge iwa-badge-ok"
            : wasmStatus === "error"
              ? "iwa-badge iwa-badge-err"
              : "iwa-badge iwa-badge-info"}
        >
          {wasmStatus}
        </span>
      </div>
      <div class="iwa-kv-list">
        <div class="iwa-kv">
          <span class="iwa-kv-label">Enclave State</span>
          <div class="iwa-kv-value">{wasmDetails}</div>
        </div>
        <div class="iwa-kv">
          <span class="iwa-kv-label">SharedArrayBuffer (COOP/COEP Isolation)</span>
          <div class="iwa-kv-value">
            {sharedArrayBufferReady ? "Available (cross-origin isolated)" : "Unavailable"}
          </div>
        </div>
      </div>
      <div style="margin-top: 12px;">
        <button
          type="button"
          class="iwa-btn iwa-btn-primary"
          disabled={wasmStatus === "booting"}
          onclick={bootLocalWasmEnclave}
        >
          {wasmStatus === "ready" ? "Re-verify WASM Enclave" : "Boot Local WASM Enclave"}
        </button>
      </div>
    </article>
  </section>

  <footer class="iwa-footer">
    <span>Integrity Block v2 (Ed25519) + Web Bundle b2</span>
    <span>COOP: same-origin &middot; COEP: require-corp &middot; CORP: same-origin</span>
  </footer>
</main>
