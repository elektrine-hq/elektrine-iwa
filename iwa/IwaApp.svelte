<script>
  import { onMount } from "svelte";
  import {
    extractWebBundleIdFromOrigin,
    getDirectSocketsCapabilities,
  } from "./direct_sockets.js";
  import {
    createOriginFetch,
    runTransparencyVerificationSuite,
  } from "../js/hooks/admin_transparency_verifier.js";

  const BUILD_BUNDLE_ID =
    typeof __IWA_WEB_BUNDLE_ID__ !== "undefined" ? __IWA_WEB_BUNDLE_ID__ : "";
  const BUILD_VERSION =
    typeof __IWA_VERSION__ !== "undefined" ? __IWA_VERSION__ : "1.0.0";

  let theme = $state("dark");
  let originUrl = $state("");
  let liveBundleId = $state(null);
  let isolatedApp = $state(false);
  let showIdentity = $state(false);

  let activeBundleId = $derived(liveBundleId || BUILD_BUNDLE_ID || "unverified");
  let originVerified = $derived(
    Boolean(
      isolatedApp &&
        liveBundleId &&
        (!BUILD_BUNDLE_ID || liveBundleId === BUILD_BUNDLE_ID),
    ),
  );

  let targetOrigin = $state("https://elektrine.com");
  let running = $state(false);
  let progressPct = $state(0);
  let progressLabel = $state("Ready to verify");
  let liveSections = $state([]);
  let report = $state(null);
  let errorMsg = $state(null);
  let filterMode = $state("all");
  let copyStatus = $state("idle");
  let bundleCopied = $state(false);
  let abortController = null;

  let activeSections = $derived(report ? report.sections : liveSections);

  let counts = $derived.by(() => {
    if (report?.summary) return report.summary;
    let pass = 0;
    let warn = 0;
    let fail = 0;
    for (const sec of liveSections) {
      for (const c of sec.checks) {
        if (c.status === "pass") pass += 1;
        else if (c.status === "warn") warn += 1;
        else fail += 1;
      }
    }
    return { pass, warn, fail, total: pass + warn + fail };
  });

  let filteredSections = $derived.by(() => {
    return activeSections
      .map((sec) => ({
        ...sec,
        visibleChecks: sec.checks.filter((c) => {
          if (filterMode === "fail") return c.status === "fail";
          if (filterMode === "warn") return c.status === "warn";
          return true;
        }),
      }))
      .filter((sec) => sec.visibleChecks.length > 0);
  });

  let bannerTone = $derived.by(() => {
    if (errorMsg) return "fail";
    if (running) return "info";
    if (!report) return "idle";
    if (counts.fail > 0) return "fail";
    if (counts.warn > 0) return "warn";
    return "pass";
  });

  let bannerBadge = $derived.by(() => {
    if (errorMsg) return "ERROR";
    if (running) return `${progressPct}%`;
    if (!report) return "IDLE";
    if (counts.fail > 0) return `${counts.fail} FAILED`;
    if (counts.warn > 0) return "VERIFIED WITH NOTES";
    return "ALL VERIFIED";
  });

  let bannerTitle = $derived.by(() => {
    if (errorMsg) return errorMsg;
    if (running) return progressLabel;
    if (!report) return "Ready to verify Elektrine cryptographic proofs.";
    if (counts.fail > 0) {
      return `${counts.fail} of ${counts.total} checks failed verification`;
    }
    if (counts.warn > 0) {
      return `All cryptographic checks passed (${counts.pass} passed, ${counts.warn} note${counts.warn === 1 ? "" : "s"})`;
    }
    return `All ${counts.pass} checks cryptographically verified`;
  });

  function applyTheme(next) {
    theme = next;
    if (typeof document !== "undefined") {
      document.documentElement.setAttribute("data-theme", next);
    }
  }

  function toggleTheme() {
    applyTheme(theme === "dark" ? "light" : "dark");
  }

  function normalizeOrigin(raw) {
    const cleaned = String(raw || "https://elektrine.com").trim().replace(/\/+$/, "");
    return /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  }

  async function runAudit() {
    if (running) {
      abortController?.abort();
    }
    abortController = typeof AbortController === "function" ? new AbortController() : null;
    running = true;
    errorMsg = null;
    report = null;
    liveSections = [];
    progressPct = 6;
    progressLabel = "Fetching public endpoints and verifying signatures…";

    try {
      const origin = normalizeOrigin(targetOrigin);
      targetOrigin = origin;
      const fetchImpl = createOriginFetch(origin);
      const result = await runTransparencyVerificationSuite({
        fetchImpl,
        signal: abortController?.signal || null,
        onProgress: ({ pct, label, sections }) => {
          progressPct = pct;
          progressLabel = label;
          liveSections = sections;
        },
      });
      report = result;
      liveSections = result.sections;
      progressPct = 100;
      progressLabel = `Completed in ${result.durationMs}ms`;
    } catch (err) {
      if (err?.name === "AbortError") return;
      errorMsg = err?.message || String(err);
      progressPct = 100;
    } finally {
      running = false;
    }
  }

  async function writeClipboardText(text) {
    if (typeof navigator !== "undefined" && typeof navigator.clipboard?.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall through to execCommand fallback below.
      }
    }
    if (typeof document === "undefined" || !document.body) return false;
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    } finally {
      ta.remove();
    }
    return ok;
  }

  async function copyReportJson() {
    if (!report) return;
    const ok = await writeClipboardText(JSON.stringify(report, null, 2));
    copyStatus = ok ? "copied" : "failed";
    setTimeout(() => {
      copyStatus = "idle";
    }, 2000);
  }

  async function copyBundleId() {
    if (!activeBundleId) return;
    const ok = await writeClipboardText(activeBundleId);
    bundleCopied = ok;
    if (ok) {
      setTimeout(() => {
        bundleCopied = false;
      }, 1500);
    }
  }

  function downloadReportJson() {
    if (!report || typeof document === "undefined") return;
    const blob = new Blob([JSON.stringify(report, null, 2) + "\n"], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `elektrine-verification-report-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function badgeClass(status) {
    if (status === "pass") return "ov-pill ov-pill-pass";
    if (status === "warn") return "ov-pill ov-pill-warn";
    return "ov-pill ov-pill-fail";
  }

  function badgeText(status) {
    if (status === "pass") return "PASS";
    if (status === "warn") return "NOTE";
    return "FAIL";
  }

  onMount(() => {
    if (
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-color-scheme: light)").matches
    ) {
      applyTheme("light");
    } else {
      applyTheme("dark");
    }

    const caps = getDirectSocketsCapabilities();
    isolatedApp = caps.isolatedApp;
    originUrl = typeof window !== "undefined" ? window.location.origin : "";
    liveBundleId = extractWebBundleIdFromOrigin(originUrl);

    void runAudit();

    return () => {
      abortController?.abort();
    };
  });
</script>

<main class="ov-shell" data-iwa-verifier>
  <header class="ov-header">
    <div class="ov-brand">
      <img class="ov-logo" src="/icon.svg" alt="Elektrine" />
      <div>
        <div class="ov-title-row">
          <h1 class="ov-title">Elektrine Offline Verifier</h1>
          <span class={originVerified ? "ov-pill ov-pill-pass" : "ov-pill ov-pill-warn"}>
            {originVerified ? "Signed IWA" : "Preview"}
          </span>
        </div>
        <p class="ov-subtitle">
          Verifies OpenPGP, FIPS 204 ML-DSA-65, AMD SEV-SNP chains, UKI pins, Key Transparency,
          Rekor, and release signatures using locally signed code.
        </p>
      </div>
    </div>

    <div class="ov-header-actions">
      <button
        type="button"
        class="ov-btn ov-btn-ghost"
        aria-expanded={showIdentity}
        onclick={() => (showIdentity = !showIdentity)}
      >
        Bundle ID
      </button>
      <button type="button" class="ov-btn ov-btn-ghost" onclick={toggleTheme}>
        {theme === "dark" ? "Light" : "Dark"}
      </button>
    </div>
  </header>

  {#if showIdentity}
    <section class="ov-identity" aria-label="Signed bundle identity">
      <dl class="ov-dl">
        <dt>Bundle version</dt>
        <dd>v{BUILD_VERSION}</dd>
        <dt>Web Bundle ID</dt>
        <dd>
          <span>{activeBundleId}</span>
          <button
            type="button"
            class="ov-btn ov-btn-ghost ov-btn-sm"
            style="margin-left: 8px; height: 22px; padding: 0 8px; font-size: 11px;"
            onclick={copyBundleId}
          >
            {bundleCopied ? "Copied" : "Copy"}
          </button>
        </dd>
        <dt>Active origin</dt>
        <dd>{originUrl || `isolated-app://${activeBundleId}/`}</dd>
      </dl>
    </section>
  {/if}

  <form
    class="ov-controls"
    onsubmit={(e) => {
      e.preventDefault();
      void runAudit();
    }}
  >
    <label class="ov-field">
      <span class="ov-label">Target origin</span>
      <input
        id="audit-origin"
        class="ov-input"
        type="url"
        bind:value={targetOrigin}
        placeholder="https://elektrine.com"
        spellcheck="false"
      />
    </label>
    <button type="submit" class="ov-btn ov-btn-primary" disabled={running}>
      {running ? "Verifying…" : "Re-run Verification"}
    </button>
  </form>

  <section class={`ov-banner ov-banner-${bannerTone}`} role="status" aria-live="polite">
    <div class="ov-banner-row">
      <div class="ov-banner-main">
        <span class={`ov-pill ov-pill-${bannerTone === "idle" ? "info" : bannerTone}`}>
          {bannerBadge}
        </span>
        <span class="ov-banner-title">{bannerTitle}</span>
      </div>
      {#if report}
        <span class="ov-banner-meta">
          {report.durationMs}ms · {report.finishedAt.replace("T", " ").replace(/\.\d+Z$/, " UTC")}
        </span>
      {:else}
        <span class="ov-banner-meta">WebCrypto · OpenPGP · ML-DSA-65</span>
      {/if}
    </div>
    <div class="ov-progress" aria-hidden="true">
      <div
        class={`ov-progress-fill ov-fill-${bannerTone}`}
        style={`width: ${Math.max(4, Math.min(100, progressPct))}%`}
      ></div>
    </div>
  </section>

  <section class="ov-kpis" aria-label="Verification summary">
    <div class="ov-kpi">
      <div class="ov-kpi-label">Passed</div>
      <div class="ov-kpi-value ov-text-pass">{counts.pass}</div>
    </div>
    <div class="ov-kpi">
      <div class="ov-kpi-label">Notes</div>
      <div class="ov-kpi-value ov-text-warn">{counts.warn}</div>
    </div>
    <div class="ov-kpi">
      <div class="ov-kpi-label">Failed</div>
      <div class="ov-kpi-value ov-text-fail">{counts.fail}</div>
    </div>
    <div class="ov-kpi">
      <div class="ov-kpi-label">Completed</div>
      <div class="ov-kpi-value">{counts.total}</div>
    </div>
  </section>

  <div class="ov-toolbar">
    <div class="ov-filters" role="group" aria-label="Filter checks">
      <button
        type="button"
        class={filterMode === "all" ? "ov-btn ov-btn-sm ov-btn-active" : "ov-btn ov-btn-sm"}
        onclick={() => (filterMode = "all")}
      >
        All ({counts.total})
      </button>
      <button
        type="button"
        class={filterMode === "fail" ? "ov-btn ov-btn-sm ov-btn-active" : "ov-btn ov-btn-sm"}
        onclick={() => (filterMode = "fail")}
      >
        Failed ({counts.fail})
      </button>
      <button
        type="button"
        class={filterMode === "warn" ? "ov-btn ov-btn-sm ov-btn-active" : "ov-btn ov-btn-sm"}
        onclick={() => (filterMode = "warn")}
      >
        Notes ({counts.warn})
      </button>
    </div>

    <div class="ov-filters">
      <button
        type="button"
        class="ov-btn ov-btn-sm"
        disabled={!report}
        onclick={copyReportJson}
      >
        {copyStatus === "copied"
          ? "Copied JSON"
          : copyStatus === "failed"
            ? "Copy blocked; use Download"
            : "Copy Report JSON"}
      </button>
      <button
        type="button"
        class="ov-btn ov-btn-sm"
        disabled={!report}
        onclick={downloadReportJson}
      >
        Download JSON
      </button>
    </div>
  </div>

  <div class="ov-sections">
    {#each filteredSections as sec (sec.id)}
      <section class="ov-section">
        <div class="ov-section-head">
          <div>
            <h2 class="ov-section-title">{sec.title}</h2>
            {#if sec.description}
              <p class="ov-section-desc">{sec.description}</p>
            {/if}
          </div>
          <div class="ov-section-counts">
            {#if sec.checks.filter((c) => c.status === "pass").length > 0}
              <span class="ov-pill ov-pill-pass">
                {sec.checks.filter((c) => c.status === "pass").length} pass
              </span>
            {/if}
            {#if sec.checks.filter((c) => c.status === "warn").length > 0}
              <span class="ov-pill ov-pill-warn">
                {sec.checks.filter((c) => c.status === "warn").length} note
              </span>
            {/if}
            {#if sec.checks.filter((c) => c.status === "fail").length > 0}
              <span class="ov-pill ov-pill-fail">
                {sec.checks.filter((c) => c.status === "fail").length} fail
              </span>
            {/if}
          </div>
        </div>

        <div class="ov-check-list">
          {#each sec.visibleChecks as check (check.id)}
            <div class="ov-check">
              <div class="ov-check-row">
                <div class="ov-check-main">
                  <div class="ov-check-title-row">
                    <span class={badgeClass(check.status)}>{badgeText(check.status)}</span>
                    <span class="ov-check-title">{check.title}</span>
                  </div>
                  <p class="ov-check-summary">{check.summary}</p>
                </div>
                <div class="ov-check-meta">
                  {#if check.endpoint}
                    <span>{check.endpoint}</span>
                  {/if}
                  {#if typeof check.durationMs === "number"}
                    <span>{check.durationMs}ms</span>
                  {/if}
                </div>
              </div>

              {#if Array.isArray(check.details) && check.details.length > 0}
                <details class="ov-details" open={check.status === "fail"}>
                  <summary>Cryptographic details ({check.details.length})</summary>
                  <ul>
                    {#each check.details as detail}
                      <li>{detail}</li>
                    {/each}
                  </ul>
                </details>
              {/if}
            </div>
          {/each}
        </div>
      </section>
    {/each}

    {#if !running && report && filteredSections.length === 0}
      <div class="ov-empty">
        {filterMode === "fail"
          ? "No failed checks - every cryptographic check passed."
          : "No checks match this filter."}
      </div>
    {/if}
  </div>
</main>
