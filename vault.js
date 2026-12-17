/* Zero-Knowledge AES-256-GCM Static Vault Loader */
(function () {
  "use strict";

  const CRED_STORAGE = "vault_cred_v1";
  const RAW_BASE_STORAGE = "vault_raw_base_v1";
  const THEME_STORAGE = "vault_theme_v2";
  const BUNDLE_FILE = "bundle.enc.json";
  const PAYLOAD_FILE = "payload.enc.json";
  const HEX_ID_RE = /^[a-f0-9]{16,64}$/i;
  const KEY_RE = /^[A-Za-z0-9_-]{42,44}={0,2}$/;
  const RAW_BASE_RE = /^(https:\/\/gist\.githubusercontent\.com\/[^/?#]+\/[a-f0-9]+\/raw\/)/i;

  let activeCred = null;
  let rawBaseUrl = "";
  let lastGistEtag = "";
  let lastDecryptedSnapshot = null;
  let lastSource = "Encrypted Store";
  let booted = false;

  function b64ToBytes(str) {
    const clean = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
    const bin = atob(clean + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function makeAuthError(msg) {
    const err = new Error(msg);
    err.isAuthFailure = true;
    return err;
  }

  function isPermanentAuthError(err) {
    if (!err) return false;
    if (err.isAuthFailure) return true;
    const status = Number(err.httpStatus || 0);
    if (status === 404 || status === 410) return true;
    const name = String(err.name || "");
    if (name === "OperationError" || name === "DataError" || name === "InvalidAccessError") return true;
    return false;
  }

  async function gunzipToString(buf) {
    if (typeof DecompressionStream !== "function") {
      throw makeAuthError("Compressed payload unsupported in this browser.");
    }
    const ds = new DecompressionStream("gzip");
    const writer = ds.writable.getWriter();
    const writeP = writer.write(new Uint8Array(buf)).then(function () {
      return writer.close();
    });
    const reader = ds.readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const step = await reader.read();
      if (step.done) break;
      if (step.value) {
        chunks.push(step.value);
        total += step.value.byteLength;
      }
    }
    await writeP;
    const merged = new Uint8Array(total);
    let off = 0;
    for (let i = 0; i < chunks.length; i += 1) {
      merged.set(chunks[i], off);
      off += chunks[i].byteLength;
    }
    return new TextDecoder().decode(merged);
  }

  async function decryptEnvelope(env, keyB64Url) {
    if (!env || env.v !== 1 || env.alg !== "AES-256-GCM" || !env.iv || !env.ct) {
      throw makeAuthError("Invalid encrypted envelope.");
    }
    const keyBytes = b64ToBytes(keyB64Url);
    if (keyBytes.length !== 32) {
      throw makeAuthError("Access key must be 256-bit.");
    }
    const iv = b64ToBytes(env.iv);
    const ct = b64ToBytes(env.ct);
    if (iv.length !== 12 || ct.length < 17) {
      throw makeAuthError("Malformed cipher frame.");
    }
    const cryptoKey = await window.crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const plainBuf = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv },
      cryptoKey,
      ct
    );
    const text = env.enc === "gzip" ? await gunzipToString(plainBuf) : new TextDecoder().decode(plainBuf);
    return JSON.parse(text);
  }

  function parseCredentials(raw) {
    const s = String(raw || "").trim();
    if (!s) return null;

    // 1. URL or #g=...&k=... fragment
    const hashIdx = s.indexOf("#");
    const frag = hashIdx >= 0 ? s.slice(hashIdx + 1) : s;
    if (frag.includes("g=") && frag.includes("k=")) {
      const sp = new URLSearchParams(frag);
      const g = (sp.get("g") || "").trim();
      const k = (sp.get("k") || "").trim();
      if (HEX_ID_RE.test(g) && KEY_RE.test(k)) {
        return { g: g, k: k };
      }
    }

    // 2. Compact id:key format
    const sep = s.indexOf(":");
    if (sep > 0) {
      const g = s.slice(0, sep).trim();
      const k = s.slice(sep + 1).trim();
      if (HEX_ID_RE.test(g) && KEY_RE.test(k)) {
        return { g: g, k: k };
      }
    }
    return null;
  }

  function loadStoredCred() {
    try {
      const raw = localStorage.getItem(CRED_STORAGE);
      if (!raw) return null;
      const obj = JSON.parse(raw);
      if (obj && HEX_ID_RE.test(String(obj.g || "")) && KEY_RE.test(String(obj.k || ""))) {
        return { g: String(obj.g), k: String(obj.k) };
      }
    } catch (_) {}
    return null;
  }

  function saveStoredCred(cred) {
    try {
      localStorage.setItem(CRED_STORAGE, JSON.stringify({ g: cred.g, k: cred.k }));
    } catch (_) {}
  }

  function clearStoredCred() {
    try {
      localStorage.removeItem(CRED_STORAGE);
      localStorage.removeItem(RAW_BASE_STORAGE);
    } catch (_) {}
  }

  function deriveRawBaseFromUrl(rawUrl) {
    const m = String(rawUrl || "").trim().match(RAW_BASE_RE);
    return m ? m[1] : "";
  }

  function loadStoredRawBase(storeId) {
    try {
      const raw = localStorage.getItem(RAW_BASE_STORAGE);
      if (!raw) return "";
      const obj = JSON.parse(raw);
      if (
        obj &&
        String(obj.g || "") === String(storeId || "") &&
        RAW_BASE_RE.test(String(obj.rawBase || "")) &&
        String(obj.rawBase || "").includes("/" + String(storeId || "") + "/raw/")
      ) {
        return String(obj.rawBase);
      }
    } catch (_) {}
    return "";
  }

  function saveStoredRawBase(storeId, base) {
    if (!storeId || !base || !RAW_BASE_RE.test(base)) return;
    try {
      localStorage.setItem(RAW_BASE_STORAGE, JSON.stringify({ g: storeId, rawBase: base }));
    } catch (_) {}
  }

  async function fetchRawJson(rawBase, fileName) {
    const url = rawBase + encodeURIComponent(fileName) + "?_t=" + Date.now();
    const resp = await fetch(url, { cache: "no-store" });
    if (!resp.ok) {
      const err = new Error("Raw store fetch failed (HTTP " + resp.status + ").");
      err.httpStatus = resp.status;
      throw err;
    }
    return await resp.json();
  }

  async function readGistFileJson(fileObj) {
    if (!fileObj) {
      throw new Error("Encrypted object missing from remote store.");
    }
    if (!fileObj.truncated && typeof fileObj.content === "string" && fileObj.content.trim()) {
      return JSON.parse(fileObj.content);
    }
    if (fileObj.raw_url) {
      const resp = await fetch(fileObj.raw_url, { cache: "no-store" });
      if (!resp.ok) throw new Error("Remote fetch failed (HTTP " + resp.status + ").");
      return await resp.json();
    }
    throw new Error("Encrypted object unreadable.");
  }

  async function fetchGistObject(storeId, opts) {
    const useEtag = Boolean(opts && opts.useEtag && lastGistEtag);
    const headers = { Accept: "application/vnd.github+json" };
    if (useEtag) {
      headers["If-None-Match"] = lastGistEtag;
    }
    // No query-string cache-buster here so conditional ETag (304 Not Modified) works cleanly.
    const resp = await fetch("https://api.github.com/gists/" + encodeURIComponent(storeId), {
      cache: "no-store",
      headers: headers,
    });
    if (resp.status === 304) {
      return { notModified: true, files: null };
    }
    if (!resp.ok) {
      const err = new Error("Store fetch failed (HTTP " + resp.status + ").");
      err.httpStatus = resp.status;
      throw err;
    }
    const etag = resp.headers ? resp.headers.get("ETag") : "";
    if (etag) {
      lastGistEtag = etag;
    }
    const obj = await resp.json();
    const files = obj && obj.files ? obj.files : {};
    const sampleRawUrl =
      (files[PAYLOAD_FILE] && files[PAYLOAD_FILE].raw_url) ||
      (files[BUNDLE_FILE] && files[BUNDLE_FILE].raw_url) ||
      "";
    const derived = deriveRawBaseFromUrl(sampleRawUrl);
    if (derived) {
      rawBaseUrl = derived;
      saveStoredRawBase(storeId, derived);
    }
    return { notModified: false, files: files };
  }

  async function fetchDecryptedPayload(cred, opts) {
    if (!cred) {
      throw new Error("Vault locked.");
    }
    const force = Boolean(opts && opts.force);
    // Pause background-tab polling completely so idle tabs never burn requests.
    if (document.hidden && !force && lastDecryptedSnapshot !== null) {
      return {
        snapshot: lastDecryptedSnapshot,
        source: lastSource,
        skippedHidden: true,
      };
    }

    if (!rawBaseUrl) {
      rawBaseUrl = loadStoredRawBase(cred.g);
    }

    // 1. Primary live-poll path: GitHub Raw CDN (unpinned raw URL with ?_t= cache-buster).
    //    Not subject to the 60 req/hr unauthenticated REST API rate limit across multi-device WiFi IPs.
    let rawErr = null;
    if (rawBaseUrl) {
      try {
        const env = await fetchRawJson(rawBaseUrl, PAYLOAD_FILE);
        const data = await decryptEnvelope(env, cred.k);
        lastDecryptedSnapshot = data;
        lastSource = "Encrypted Store (Raw CDN)";
        return { snapshot: data, source: lastSource };
      } catch (err) {
        rawErr = err;
      }
    }

    // 2. Fallback / discovery path: REST API with conditional If-None-Match ETag (304 Not Modified).
    try {
      const res = await fetchGistObject(cred.g, { useEtag: lastDecryptedSnapshot !== null });
      if (res.notModified && lastDecryptedSnapshot !== null) {
        lastSource = "Encrypted Store (API 304)";
        return {
          snapshot: lastDecryptedSnapshot,
          source: lastSource,
          notModified: true,
        };
      }
      const env = await readGistFileJson(res.files[PAYLOAD_FILE]);
      const data = await decryptEnvelope(env, cred.k);
      lastDecryptedSnapshot = data;
      lastSource = "Encrypted Store (API)";
      return { snapshot: data, source: lastSource };
    } catch (apiErr) {
      throw rawErr && (apiErr.httpStatus === 403 || apiErr.httpStatus === 429) ? rawErr : apiErr;
    }
  }

  async function fetchDecryptedFile(cred, fileName) {
    if (!cred) {
      throw new Error("Vault locked.");
    }
    const fname = String(fileName || "").trim();
    if (!fname) {
      throw new Error("Filename required.");
    }
    if (!rawBaseUrl) {
      rawBaseUrl = loadStoredRawBase(cred.g);
    }
    let rawErr = null;
    if (rawBaseUrl) {
      try {
        const env = await fetchRawJson(rawBaseUrl, fname);
        return await decryptEnvelope(env, cred.k);
      } catch (err) {
        rawErr = err;
      }
    }
    try {
      const res = await fetchGistObject(cred.g, { useEtag: false });
      const env = await readGistFileJson(res.files[fname]);
      return await decryptEnvelope(env, cred.k);
    } catch (apiErr) {
      throw rawErr && (apiErr.httpStatus === 403 || apiErr.httpStatus === 429) ? rawErr : apiErr;
    }
  }

  function setError(msg) {
    const el = document.getElementById("v-err");
    if (!el) return;
    if (!msg) {
      el.textContent = "";
      el.classList.add("v-hidden");
    } else {
      el.textContent = msg;
      el.classList.remove("v-hidden");
    }
  }

  function setStatus(txt) {
    const el = document.getElementById("v-status");
    if (el) el.textContent = txt;
  }

  function setTheme(t, persist) {
    const next = t === "paper" ? "paper" : "ink";
    document.documentElement.setAttribute("data-theme", next);
    if (persist) {
      try {
        localStorage.setItem(THEME_STORAGE, next);
      } catch (_) {}
    }
    const btn = document.getElementById("v-theme-btn");
    if (btn) btn.textContent = next === "ink" ? "Paper" : "Ink";
  }

  function lockVault() {
    clearStoredCred();
    activeCred = null;
    rawBaseUrl = "";
    lastGistEtag = "";
    lastDecryptedSnapshot = null;
    try {
      window.location.replace(window.location.pathname + window.location.search);
    } catch (_) {
      window.location.reload();
    }
  }

  function getDeviceLink() {
    if (!activeCred) return "";
    const base = window.location.origin + window.location.pathname;
    return base + "#g=" + encodeURIComponent(activeCred.g) + "&k=" + encodeURIComponent(activeCred.k);
  }

  async function unlockWithCred(cred, persist) {
    setError("");
    setStatus("DECRYPTING...");
    try {
      let bundle = null;
      let payload = null;
      let initialSource = "Encrypted Store (API)";

      // Fast reload path: if raw CDN base is cached for this store, fetch bundle + payload with 0 REST API calls.
      const cachedRaw = loadStoredRawBase(cred.g);
      if (cachedRaw) {
        try {
          const pair = await Promise.all([
            fetchRawJson(cachedRaw, BUNDLE_FILE),
            fetchRawJson(cachedRaw, PAYLOAD_FILE),
          ]);
          bundle = await decryptEnvelope(pair[0], cred.k);
          payload = await decryptEnvelope(pair[1], cred.k);
          rawBaseUrl = cachedRaw;
          initialSource = "Encrypted Store (Raw CDN)";
        } catch (_) {
          bundle = null;
          payload = null;
        }
      }

      // First-device unlock (or CDN fallback): single REST API fetch discovers & caches rawBaseUrl for all future polls.
      if (!bundle || !payload) {
        const res = await fetchGistObject(cred.g, { useEtag: false });
        const bundleEnv = await readGistFileJson(res.files[BUNDLE_FILE]);
        const payloadEnv = await readGistFileJson(res.files[PAYLOAD_FILE]);
        bundle = await decryptEnvelope(bundleEnv, cred.k);
        payload = await decryptEnvelope(payloadEnv, cred.k);
        initialSource = "Encrypted Store (API)";
      }

      if (!bundle || typeof bundle.js !== "string" || typeof bundle.body_html !== "string") {
        throw makeAuthError("Decrypted bundle invalid.");
      }

      activeCred = cred;
      lastDecryptedSnapshot = payload;
      lastSource = initialSource;
      if (persist) {
        saveStoredCred(cred);
        if (rawBaseUrl) saveStoredRawBase(cred.g, rawBaseUrl);
      }

      if (bundle.title) {
        document.title = String(bundle.title);
      }

      const oldStyle = document.getElementById("vault-bundle-css");
      if (oldStyle) oldStyle.remove();
      if (bundle.css) {
        const styleEl = document.createElement("style");
        styleEl.id = "vault-bundle-css";
        styleEl.textContent = bundle.css;
        document.head.appendChild(styleEl);
      }

      const mount = document.getElementById("vault-mount");
      const lockEl = document.getElementById("vault-lock");
      mount.innerHTML = bundle.body_html;
      lockEl.classList.add("v-hidden");
      mount.classList.remove("v-hidden");

      window.__VAULT_CTX__ = {
        gistId: cred.g,
        keyB64Url: cred.k,
        pollSeconds: 65,
        initialSnapshot: payload,
        initialSource: initialSource,
        fetchDecryptedSnapshot: function (opts) {
          return fetchDecryptedPayload(activeCred, opts);
        },
        fetchDecryptedFile: function (fileName) {
          return fetchDecryptedFile(activeCred, fileName);
        },
        lockVault: lockVault,
        getDeviceLink: getDeviceLink,
      };

      booted = true;
      const runner = new Function(bundle.js);
      runner();
      return true;
    } catch (err) {
      if (!booted) {
        const msg = err && err.message ? err.message : "Decryption failed.";
        if (isPermanentAuthError(err)) {
          clearStoredCred();
          activeCred = null;
          rawBaseUrl = "";
          lastGistEtag = "";
          lastDecryptedSnapshot = null;
          setStatus("LOCKED");
          setError("Access denied — invalid or revoked token (" + msg + ")");
        } else {
          // Transient network/rate-limit/5xx failure: preserve saved device credential so one tap retries cleanly.
          setStatus("RETRY NEEDED");
          setError("Temporary network error — Retry (" + msg + ")");
          const sub = document.getElementById("v-submit");
          if (sub && loadStoredCred()) {
            sub.textContent = "Retry Unlock";
          }
        }
      }
      return false;
    }
  }

  async function boot() {
    let savedTheme = null;
    try {
      const s = localStorage.getItem(THEME_STORAGE);
      if (s === "ink" || s === "paper") savedTheme = s;
    } catch (_) {}
    setTheme(savedTheme || "ink", false);

    const themeBtn = document.getElementById("v-theme-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        const cur = document.documentElement.getAttribute("data-theme") || "ink";
        setTheme(cur === "ink" ? "paper" : "ink", true);
      });
    }

    const showBtn = document.getElementById("v-show-btn");
    const tokenInp = document.getElementById("v-token");
    if (showBtn && tokenInp) {
      showBtn.addEventListener("click", function () {
        const isPwd = tokenInp.type === "password";
        tokenInp.type = isPwd ? "text" : "password";
        showBtn.textContent = isPwd ? "Hide" : "Show";
      });
    }

    const form = document.getElementById("v-form");
    if (form) {
      form.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        const raw = tokenInp ? tokenInp.value : "";
        const parsed = String(raw || "").trim() ? parseCredentials(raw) : loadStoredCred();
        if (!parsed) {
          setError("Invalid format. Open your private #g=...&k=... device link or paste id:key.");
          return;
        }
        const sub = document.getElementById("v-submit");
        if (sub) {
          sub.disabled = true;
          sub.textContent = "Decrypting...";
        }
        const ok = await unlockWithCred(parsed, true);
        if (sub && !ok) {
          sub.disabled = false;
          sub.textContent = loadStoredCred() ? "Retry Unlock" : "Unlock Vault";
        }
      });
    }

    // 1. Ingest #g=...&k=... fragment and immediately scrub URL bar
    let cred = null;
    if (window.location.hash && window.location.hash.length > 1) {
      cred = parseCredentials(window.location.hash);
      if (cred) {
        saveStoredCred(cred);
        try {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        } catch (_) {}
      }
    }

    // 2. Fallback to persisted device credential
    if (!cred) {
      cred = loadStoredCred();
    }

    if (cred) {
      await unlockWithCred(cred, true);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
