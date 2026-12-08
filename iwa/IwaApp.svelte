<script>
  import { onMount } from "svelte";
  import {
    DirectTcpChannel,
    DirectUdpChannel,
    LocalLoopbackBridgeServer,
    NOX_CELL_BYTES,
    NOX_CELL_TYPE_DATA,
    NOX_CELL_TYPE_STUN,
    NOX_CELL_TYPE_WIREGUARD,
    encodeNoxCell,
    extractWebBundleIdFromOrigin,
    getDirectSocketsCapabilities,
    openAttestedTcpChannel,
    selectTransportStrategy,
  } from "./direct_sockets.js";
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
  let datagramStrategy = $derived(
    selectTransportStrategy({
      env: capabilities.udp ? { UDPSocket: globalThis.UDPSocket } : {},
      webTransportUrl: "https://elektrine.com/wt",
      ohttpRelayUrl: "https://elektrine.com/api/ohttp",
    }),
  );

  // Direct TCP probe state
  let tcpHost = $state("mx.elektrine.com");
  let tcpPort = $state(443);
  let tcpMode = $state("ra-tls");
  let tcpExpectedMeasurement = $state("");
  let tcpProbing = $state(false);
  let tcpLog = $state("Ready. Select RA-TLS Edge, IMAPS (993), or Submission (465) and probe.");

  // Direct UDP probe state
  let udpHost = $state("nox.elektrine.com");
  let udpPort = $state(4433);
  let udpKind = $state("nox");
  let udpPayload = $state("elektrine-iwa-nox-probe");
  let udpProbing = $state(false);
  let udpLog = $state("Ready. Every datagram is framed as a fixed 1024-byte Nox/WireGuard cell.");

  // Loopback bridge state
  let bridgeProtocol = $state("imap");
  let bridgePort = $state(1143);
  let bridgeRunning = $state(false);
  let bridgeBoundPort = $state(null);
  let bridgeStatus = $state("Stopped (loopback 127.0.0.1 only)");
  let activeBridge = null;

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

  function applyTcpPreset(host, port, mode) {
    tcpHost = host;
    tcpPort = port;
    tcpMode = mode;
  }

  function applyUdpPreset(host, port, kind) {
    udpHost = host;
    udpPort = port;
    udpKind = kind;
  }

  async function runTcpProbe() {
    tcpProbing = true;
    const started = performance.now();
    const controller = new AbortController();
    const portNum = Number(tcpPort);

    try {
      if (!capabilities.tcp) {
        tcpLog =
          "TCPSocket unavailable outside an installed Chromium Isolated Web App.\n" +
          `Target: ${tcpHost}:${portNum} (${tcpMode.toUpperCase()})\n` +
          "Install elektrine.swbn in Chromium to enable zero-WebPKI Direct Sockets TCP.";
        return;
      }

      if (tcpMode === "ra-tls") {
        const measurement = tcpExpectedMeasurement.trim();
        if (!/^[0-9a-f]{96}$/i.test(measurement)) {
          tcpLog =
            "RA-TLS mode requires a pinned 96-hex-char SHA-384 UKI measurement.\n" +
            "Refusing to connect without an explicit hardware pin (zero trust in WebPKI).";
          return;
        }
        const channel = await openAttestedTcpChannel({
          host: tcpHost,
          port: portNum,
          expectedUkiMeasurements: [measurement],
          timeoutMs: 8000,
          signal: controller.signal,
        });
        const elapsed = Math.round(performance.now() - started);
        tcpLog =
          `RA-TLS VERIFIED in ${elapsed}ms\n` +
          `Peer: ${channel.remoteAddress}:${channel.remotePort}\n` +
          `Generation: ${channel.attestation.generation || "custom"}\n` +
          `Measurement: ${channel.attestation.measurementHex}`;
        await channel.close();
      } else {
        const channel = new DirectTcpChannel(tcpHost, portNum, { defaultTimeoutMs: 6000 });
        await channel.open({ signal: controller.signal, timeoutMs: 6000 });
        const elapsed = Math.round(performance.now() - started);
        const peer = `${channel.remoteAddress}:${channel.remotePort}`;
        let bannerText = "(no immediate banner)";
        try {
          const chunk = await channel.readChunk({ timeoutMs: 1500 });
          if (chunk && chunk.byteLength > 0) {
            bannerText = new TextDecoder().decode(chunk.subarray(0, 200)).trim();
          }
        } catch {
          // Many TLS/edge ports wait for ClientHello first.
        }
        await channel.close();
        tcpLog =
          `TCP CONNECTED in ${elapsed}ms\n` +
          `Peer: ${peer}\n` +
          `Banner: ${bannerText}`;
      }
    } catch (err) {
      const elapsed = Math.round(performance.now() - started);
      tcpLog = `TCP probe failed after ${elapsed}ms (${err?.code || "ERROR"}):\n${err?.message || err}`;
    } finally {
      tcpProbing = false;
    }
  }

  async function runUdpProbe() {
    udpProbing = true;
    const started = performance.now();
    const portNum = Number(udpPort);
    const cellType =
      udpKind === "stun"
        ? NOX_CELL_TYPE_STUN
        : udpKind === "quic"
          ? NOX_CELL_TYPE_WIREGUARD
          : NOX_CELL_TYPE_DATA;

    try {
      const previewCell = encodeNoxCell(udpPayload, { cellType, sequence: 1 });
      if (!capabilities.udp) {
        udpLog =
          `Built fixed ${previewCell.byteLength}-byte Nox cell (type=0x${cellType.toString(16).padStart(2, "0")}).\n` +
          `UDPSocket unavailable outside Chromium IWA; automatic fallback strategy: ${datagramStrategy.toUpperCase()}.`;
        return;
      }

      const channel = new DirectUdpChannel({
        remoteAddress: udpHost,
        remotePort: portNum,
        defaultTimeoutMs: 5000,
      });
      await channel.open({ timeoutMs: 5000 });
      const sent = await channel.sendCell(udpPayload, { cellType, timeoutMs: 3000 });
      let replyLine = "No UDP reply within 1500ms (datagram sent cleanly).";
      try {
        const reply = await channel.receiveCell({ timeoutMs: 1500, skipCover: true });
        if (reply) {
          replyLine = `Reply cell seq=${reply.sequence}, payload=${reply.payload.byteLength}B / ${reply.rawLength}B`;
        }
      } catch {
        // Timeout waiting for UDP echo is normal for one-way probes.
      }
      await channel.close();
      const elapsed = Math.round(performance.now() - started);
      udpLog =
        `UDP CELL SENT (${sent.bytesSent}B, seq=${sent.sequence}) in ${elapsed}ms\n` +
        `Target: ${udpHost}:${portNum}\n${replyLine}`;
    } catch (err) {
      const elapsed = Math.round(performance.now() - started);
      udpLog = `UDP probe failed after ${elapsed}ms (${err?.code || "ERROR"}):\n${err?.message || err}`;
    } finally {
      udpProbing = false;
    }
  }

  async function toggleLoopbackBridge() {
    if (bridgeRunning && activeBridge) {
      await activeBridge.stop();
      activeBridge = null;
      bridgeRunning = false;
      bridgeBoundPort = null;
      bridgeStatus = "Stopped (loopback 127.0.0.1 only)";
      return;
    }

    if (!capabilities.tcpServer) {
      bridgeStatus = "TCPServerSocket unavailable (requires Chromium IWA direct-sockets-private)";
      return;
    }

    try {
      activeBridge = new LocalLoopbackBridgeServer({
        host: "127.0.0.1",
        localPort: Number(bridgePort) || 0,
        protocol: bridgeProtocol,
        sendGreeting: true,
        onError: (err) => {
          bridgeStatus = `Bridge error: ${err?.message || err}`;
        },
      });
      await activeBridge.start({ timeoutMs: 5000 });
      bridgeRunning = true;
      bridgeBoundPort = activeBridge.localPort;
      bridgeStatus = `Listening on ${activeBridge.localAddress}:${activeBridge.localPort} (${bridgeProtocol.toUpperCase()})`;
    } catch (err) {
      activeBridge = null;
      bridgeRunning = false;
      bridgeStatus = `Bridge start failed: ${err?.message || err}`;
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

    return () => {
      if (activeBridge) {
        activeBridge.stop().catch(() => {});
        activeBridge = null;
      }
    };
  });
</script>

<main class="iwa-shell">
  <header class="iwa-topbar">
    <div class="iwa-brand">
      <img class="iwa-logo" src="/icon.svg" alt="Elektrine mark" />
      <div>
        <h1 class="iwa-title">Elektrine Isolated Web App</h1>
        <p class="iwa-subtitle">
          Signed Web Bundle v{BUILD_VERSION} &middot; Zero-WebPKI Direct Sockets &amp; Local WASM Enclave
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
        <h2 class="iwa-card-title">Direct Sockets &amp; Isolation</h2>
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
          <span class="iwa-kv-label">Selected Datagram Transport Strategy</span>
          <div class="iwa-kv-value">
            {datagramStrategy} (fixed {NOX_CELL_BYTES}-byte Nox/WireGuard cells)
          </div>
        </div>
        <div class="iwa-kv">
          <span class="iwa-kv-label">Loopback Mail Bridge (127.0.0.1)</span>
          <div class="iwa-kv-value">{bridgeStatus}</div>
        </div>
      </div>
      <div class="iwa-form-row" style="margin-top: 10px;">
        <select class="iwa-select" bind:value={bridgeProtocol} aria-label="Loopback bridge protocol">
          <option value="imap">IMAP4rev2 Bridge</option>
          <option value="smtp">ESMTP Submission Bridge</option>
          <option value="jmap">JMAP Local Bridge</option>
        </select>
        <input
          class="iwa-input"
          type="number"
          min="0"
          max="65535"
          bind:value={bridgePort}
          aria-label="Loopback port"
        />
      </div>
      <button type="button" class="iwa-btn iwa-btn-accent" onclick={toggleLoopbackBridge}>
        {bridgeRunning ? `Stop Bridge (:${bridgeBoundPort})` : "Start 127.0.0.1 Bridge"}
      </button>
    </article>
  </section>

  <section class="iwa-grid">
    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">Direct TCP Probe (RA-TLS / IMAPS / Edge)</h2>
        <span class="iwa-badge iwa-badge-info">Zero-WebPKI</span>
      </div>
      <div class="iwa-presets">
        <button
          type="button"
          class="iwa-btn iwa-btn-sm"
          onclick={() => applyTcpPreset("mx.elektrine.com", 443, "ra-tls")}
        >
          RA-TLS Edge :443
        </button>
        <button
          type="button"
          class="iwa-btn iwa-btn-sm"
          onclick={() => applyTcpPreset("mail.elektrine.com", 993, "raw")}
        >
          IMAPS :993
        </button>
        <button
          type="button"
          class="iwa-btn iwa-btn-sm"
          onclick={() => applyTcpPreset("mail.elektrine.com", 465, "raw")}
        >
          SMTPS :465
        </button>
      </div>
      <div class="iwa-form-row">
        <input class="iwa-input" type="text" bind:value={tcpHost} placeholder="host" aria-label="TCP host" />
        <input class="iwa-input" type="number" min="1" max="65535" bind:value={tcpPort} aria-label="TCP port" />
      </div>
      <div class="iwa-field">
        <label for="tcp-mode">Handshake Mode</label>
        <select id="tcp-mode" class="iwa-select" bind:value={tcpMode}>
          <option value="ra-tls">RA-TLS (AMD SEV-SNP SNP_GET_REPORT pin)</option>
          <option value="raw">Raw Direct TCP Connect / Banner</option>
        </select>
      </div>
      {#if tcpMode === "ra-tls"}
        <div class="iwa-field">
          <label for="uki-pin">Pinned UKI Measurement (96-char SHA-384 hex)</label>
          <input
            id="uki-pin"
            class="iwa-input"
            type="text"
            bind:value={tcpExpectedMeasurement}
            placeholder="96 hex chars (AMD SEV-SNP launch measurement)"
          />
        </div>
      {/if}
      <button type="button" class="iwa-btn iwa-btn-primary" disabled={tcpProbing} onclick={runTcpProbe}>
        {tcpProbing ? "Probing TCP..." : "Run Direct TCP Probe"}
      </button>
      <pre class="iwa-log">{tcpLog}</pre>
    </article>

    <article class="iwa-card">
      <div class="iwa-card-header">
        <h2 class="iwa-card-title">Direct UDP Probe (Nox / QUIC / STUN)</h2>
        <span class="iwa-badge iwa-badge-info">1024B Cell</span>
      </div>
      <div class="iwa-presets">
        <button
          type="button"
          class="iwa-btn iwa-btn-sm"
          onclick={() => applyUdpPreset("nox.elektrine.com", 4433, "nox")}
        >
          Nox Mix :4433
        </button>
        <button
          type="button"
          class="iwa-btn iwa-btn-sm"
          onclick={() => applyUdpPreset("edge.elektrine.com", 51820, "quic")}
        >
          QUIC / WG :51820
        </button>
        <button
          type="button"
          class="iwa-btn iwa-btn-sm"
          onclick={() => applyUdpPreset("stun.elektrine.com", 3478, "stun")}
        >
          STUN :3478
        </button>
      </div>
      <div class="iwa-form-row">
        <input class="iwa-input" type="text" bind:value={udpHost} placeholder="remoteAddress" aria-label="UDP host" />
        <input class="iwa-input" type="number" min="1" max="65535" bind:value={udpPort} aria-label="UDP port" />
      </div>
      <div class="iwa-field">
        <label for="udp-payload">Cell Payload (padded to 1024B with CSPRNG)</label>
        <input id="udp-payload" class="iwa-input" type="text" bind:value={udpPayload} />
      </div>
      <button type="button" class="iwa-btn iwa-btn-primary" disabled={udpProbing} onclick={runUdpProbe}>
        {udpProbing ? "Sending 1024B Cell..." : "Send Direct UDP Cell"}
      </button>
      <pre class="iwa-log">{udpLog}</pre>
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

  <footer class="iwa-footer">
    <span>Integrity Block v2 (Ed25519) + Web Bundle b2</span>
    <span>COOP: same-origin &middot; COEP: require-corp &middot; CORP: same-origin</span>
  </footer>
</main>
