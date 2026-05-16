// app.js
// Vanilla JS SPA engine for SecureAuth.
// Zero dependencies. Zero frameworks. Pure DOM API + Fetch API.
// ─────────────────────────────────────────────────────────────

"use strict";

// ═══════════════════════════════════════════════════════════════
// SECTION 1 — CONFIGURATION
// ═══════════════════════════════════════════════════════════════

// Central config object. Every magic string lives here.
// In production, API_BASE would be read from a build-time env variable.
// Having it in one place means a URL change requires editing exactly one line.
const CONFIG = {
  API_BASE: "api", // Relative path — works on any domain.
  TOKEN_KEY: "secureauth_token", // The localStorage key name.
  ENDPOINTS: {
    register: "register.php",
    login: "login.php",
    dashboard: "dashboard.php",
  },
};

// ═══════════════════════════════════════════════════════════════
// SECTION 2 — DOM ELEMENT REGISTRY
// ═══════════════════════════════════════════════════════════════

// We query the DOM ONCE at startup and store references.
//
// WHY: document.getElementById() triggers a DOM traversal every call.
// For a small app this is negligible, but it's a good practice that
// scales — and it shows discipline in an interview.
//
// WHY NOT querySelector everywhere: getElementById is O(1) via the
// browser's internal id→element hash map. querySelector is O(n) DOM walk.
const DOM = {
  // Views
  authView: document.getElementById("auth-view"),
  dashboardView: document.getElementById("dashboard-view"),

  // Tabs
  tabs: document.querySelectorAll(".tab"),
  loginPanel: document.getElementById("login-panel"),
  registerPanel: document.getElementById("register-panel"),

  // Login form
  loginUsername: document.getElementById("login-username"),
  loginPassword: document.getElementById("login-password"),
  loginBtn: document.getElementById("login-btn"),

  // Register form
  regUsername: document.getElementById("reg-username"),
  regPassword: document.getElementById("reg-password"),
  registerBtn: document.getElementById("register-btn"),

  // Auth message
  authMessage: document.getElementById("auth-message"),

  // Dashboard
  welcomeMsg: document.getElementById("welcome-message"),
  logoutBtn: document.getElementById("logout-btn"),
  payloadJson: document.getElementById("payload-json"),
  dashMessage: document.getElementById("dashboard-message"),

  // JWT inspector — the three colour-coded spans
  tokenHeader: document.getElementById("token-header"),
  tokenPayload: document.getElementById("token-payload"),
  tokenSignature: document.getElementById("token-signature"),
};

// ═══════════════════════════════════════════════════════════════
// SECTION 3 — TOKEN MANAGEMENT MODULE
// ═══════════════════════════════════════════════════════════════

// A self-contained module using an IIFE (Immediately Invoked Function
// Expression). This creates a private scope — TOKEN_KEY is not a global.
//
// WHY localStorage vs sessionStorage vs cookies:
//
//   localStorage  — Persists across tabs and browser restarts.
//                   Survives page refresh. XSS-accessible (JS can read it).
//                   Simple, synchronous API.
//
//   sessionStorage — Cleared when the tab closes. XSS-accessible.
//                   Better for sensitive sessions, worse UX.
//
//   HttpOnly Cookie — NOT accessible by JS at all. The browser attaches it
//                   automatically to every request (CSRF risk, mitigated by
//                   SameSite=Strict). The most secure option for production.
//
// FOR THIS PROJECT we use localStorage for educational clarity — you can
// SEE the token. The interview answer is: "In production I would use an
// HttpOnly, Secure, SameSite=Strict cookie to eliminate the XSS attack
// surface entirely. localStorage is acceptable only if you have a robust
// Content Security Policy and trust your JS supply chain."
const TokenStore = (() => {
  const KEY = CONFIG.TOKEN_KEY;

  return {
    // Write token to localStorage.
    set(token) {
      localStorage.setItem(KEY, token);
    },

    // Read token. Returns null if not present.
    get() {
      return localStorage.getItem(KEY);
    },

    // Delete token — called on logout or 401 response.
    remove() {
      localStorage.removeItem(KEY);
    },

    // Decode the payload WITHOUT verifying the signature.
    // IMPORTANT: This is for DISPLAY ONLY — never trust this data
    // for access control. Signature verification happens on the server.
    // Any client-side "verification" is security theatre — the client
    // could be compromised. The server is the only trust boundary.
    decodePayload(token) {
      try {
        const parts = token.split(".");
        if (parts.length !== 3) return null;

        // The payload is the second segment. Base64URL → Base64 → JSON.
        // atob() decodes standard Base64. We must restore the padding
        // and swap back the URL-safe chars first.
        const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");

        // Pad to a multiple of 4 characters.
        const padded = base64.padEnd(
          base64.length + ((4 - (base64.length % 4)) % 4),
          "=",
        );

        return JSON.parse(atob(padded));
      } catch {
        return null; // Malformed token — silently return null.
      }
    },

    // Check if the locally stored token is worth sending to the server.
    // This is a UX optimisation ONLY — the server always re-verifies.
    // We avoid a round-trip when we already know the token is stale.
    isExpiredLocally(token) {
      const payload = this.decodePayload(token);
      if (!payload || !payload.exp) return true;
      // Add a 5-second buffer to account for clock skew between
      // the user's browser clock and the server clock.
      return Date.now() / 1000 >= payload.exp - 5;
    },
  };
})();

// ═══════════════════════════════════════════════════════════════
// SECTION 4 — HTTP CLIENT MODULE
// ═══════════════════════════════════════════════════════════════

// A thin wrapper around fetch() that standardises:
//   - JSON serialisation of request bodies
//   - Automatic Authorization header injection
//   - Centralised error handling for 401 responses
//
// WHY wrap fetch(): Raw fetch() has two frustrating behaviours:
//   1. It only rejects on network failure. A 401 or 500 is a "successful"
//      fetch — you must manually check response.ok.
//   2. There's no built-in request interceptor for auth headers.
// Our wrapper fixes both.
const Http = {
  async request(endpoint, options = {}) {
    const url = `${CONFIG.API_BASE}/${endpoint}`;

    // Build the headers object.
    const headers = {
      "Content-Type": "application/json",
      ...options.headers, // Allow caller to override/extend.
    };

    // Inject the Bearer token if one exists in storage.
    // This is the client-side implementation of RFC 6750 (Bearer Token Usage).
    const token = TokenStore.get();
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    const response = await fetch(url, {
      ...options,
      headers,
      // Serialise the body if it's a plain object.
      body: options.body ? JSON.stringify(options.body) : undefined,
    });

    // Parse the JSON body regardless of status code.
    // We need the error message even on a 4xx response.
    const data = await response.json();

    // Centralised 401 handler: if ANY request to any endpoint returns
    // 401, the token is invalid or expired. Clear storage and force
    // the user back to the login screen immediately.
    // This is the "auth interceptor" pattern from frameworks like Axios.
    if (response.status === 401) {
      TokenStore.remove();
      App.showAuthView();
      // Still throw so the calling code knows the request failed.
      throw new ApiError("Session expired. Please log in again.", 401);
    }

    // For other non-2xx responses, throw with the server's error message.
    if (!response.ok) {
      throw new ApiError(
        data.error || "An unexpected error occurred",
        response.status,
      );
    }

    return data;
  },

  // Convenience methods — semantic wrappers.
  post(endpoint, body) {
    return this.request(endpoint, { method: "POST", body });
  },

  get(endpoint) {
    return this.request(endpoint, { method: "GET" });
  },
};

// Custom error class so we can distinguish API errors from JS runtime errors.
// Extends Error to preserve the stack trace.
class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// ═══════════════════════════════════════════════════════════════
// SECTION 5 — UI UTILITIES
// ═══════════════════════════════════════════════════════════════

const UI = {
  // Show a status message in the given element.
  // type: 'success' | 'error' | 'info'
  showMessage(el, text, type = "info") {
    el.textContent = text;
    // Remove all state classes, then add the new one.
    el.className = `message ${type}`;
  },

  clearMessage(el) {
    el.textContent = "";
    el.className = "message hidden";
  },

  // Disable a button and show a loading label while an async op runs.
  // Returns a cleanup function that restores the button.
  // WHY: Preventing double-submission is critical. Without this, a user
  // can click "Login" twice and fire two concurrent requests, potentially
  // causing race conditions.
  setLoading(btn, loadingText) {
    const originalText = btn.textContent;
    btn.disabled = true;
    btn.textContent = loadingText;
    return () => {
      btn.disabled = false;
      btn.textContent = originalText;
    };
  },

  // ── JWT INSPECTOR ──────────────────────────────────────────
  // Splits a raw JWT string on '.' and populates the three colour-coded
  // spans in the dashboard. Pure display — no crypto.
  renderTokenInspector(token) {
    const parts = token.split(".");
    if (parts.length !== 3) return;

    DOM.tokenHeader.textContent = parts[0];
    DOM.tokenPayload.textContent = parts[1];
    DOM.tokenSignature.textContent = parts[2];
  },

  // ── PAYLOAD RENDERER ───────────────────────────────────────
  // Decodes and pretty-prints the JWT payload for the dashboard display.
  renderPayload(token) {
    const payload = TokenStore.decodePayload(token);
    if (!payload) {
      DOM.payloadJson.textContent = "Unable to decode payload.";
      return;
    }

    // Convert UNIX timestamps to readable dates for display.
    const display = { ...payload };
    if (display.iat)
      display.iat = `${display.iat} (${new Date(display.iat * 1000).toLocaleString()})`;
    if (display.exp)
      display.exp = `${display.exp} (${new Date(display.exp * 1000).toLocaleString()})`;

    // JSON.stringify with 2-space indent produces readable output.
    DOM.payloadJson.textContent = JSON.stringify(display, null, 2);
  },
};

// ═══════════════════════════════════════════════════════════════
// SECTION 6 — APPLICATION CONTROLLER
// ═══════════════════════════════════════════════════════════════

// The App object is the top-level state machine.
// It owns view transitions and coordinates between TokenStore,
// Http, and UI. It does not do DOM manipulation directly —
// that is UI's job.
const App = {
  // ── VIEW TRANSITIONS ───────────────────────────────────────
  // View management is just CSS class toggling.
  // No virtual DOM. No router. No hash-based navigation.
  // The two views are ALWAYS in the DOM — we just show one at a time.

  showDashboard() {
    DOM.authView.classList.remove("active");
    DOM.dashboardView.classList.add("active");
  },

  showAuthView() {
    DOM.dashboardView.classList.remove("active");
    DOM.authView.classList.add("active");
  },

  // ── DASHBOARD LOADER ───────────────────────────────────────
  // Called after a successful login OR on page load if a valid
  // token is already in localStorage. Makes the authenticated
  // API request to prove the token works end-to-end.
  async loadDashboard() {
    const token = TokenStore.get();
    if (!token) {
      this.showAuthView();
      return;
    }

    // Client-side expiry pre-check. If the token is already stale,
    // skip the network round-trip. The server would reject it anyway.
    if (TokenStore.isExpiredLocally(token)) {
      TokenStore.remove();
      this.showAuthView();
      UI.showMessage(
        DOM.authMessage,
        "Your session has expired. Please log in again.",
        "info",
      );
      return;
    }

    this.showDashboard();

    // Immediately render what we can from localStorage — this is the
    // "optimistic UI" pattern. The screen populates instantly without
    // waiting for the network. The API call that follows either confirms
    // this or redirects to login on 401.
    UI.renderTokenInspector(token);
    UI.renderPayload(token);

    try {
      // Make the authenticated request to the secured endpoint.
      // Http.get() automatically injects the Authorization: Bearer header.
      const data = await Http.get(CONFIG.ENDPOINTS.dashboard);

      // Update the welcome message with the server-confirmed username.
      DOM.welcomeMsg.textContent = data.message;
    } catch (err) {
      // The 401 case is already handled by Http.request() centrally.
      // Other errors (network down, 500) show a message in the dashboard.
      if (err.status !== 401) {
        UI.showMessage(DOM.dashMessage, `Error: ${err.message}`, "error");
      }
    }
  },

  // ── AUTH HANDLERS ──────────────────────────────────────────

  async handleLogin() {
    const username = DOM.loginUsername.value.trim();
    const password = DOM.loginPassword.value;

    // Client-side presence check — not a security control, just UX.
    // The server validates independently. Never trust the client.
    if (!username || !password) {
      UI.showMessage(
        DOM.authMessage,
        "Please enter both username and password.",
        "error",
      );
      return;
    }

    // Disable the button to prevent double-submission.
    const restore = UI.setLoading(DOM.loginBtn, "Signing in…");
    UI.clearMessage(DOM.authMessage);

    try {
      const data = await Http.post(CONFIG.ENDPOINTS.login, {
        username,
        password,
      });

      // Store the JWT. This is the moment the user becomes "logged in"
      // on the client side. From here, every request carries this token.
      TokenStore.set(data.token);

      // Clear the password field immediately after a successful login.
      // Leaving credentials in a form field is a security hygiene issue.
      DOM.loginPassword.value = "";
      DOM.loginUsername.value = "";

      // Transition to the dashboard.
      await this.loadDashboard();
    } catch (err) {
      // Display the server's error message (e.g. "Invalid credentials").
      // We show a generic message for security — we don't tell the user
      // whether the username or the password was wrong.
      UI.showMessage(DOM.authMessage, err.message, "error");
    } finally {
      // always runs — re-enables the button whether we succeeded or failed.
      restore();
    }
  },

  async handleRegister() {
    const username = DOM.regUsername.value.trim();
    const password = DOM.regPassword.value;

    if (!username || !password) {
      UI.showMessage(DOM.authMessage, "Please fill in all fields.", "error");
      return;
    }

    const restore = UI.setLoading(DOM.registerBtn, "Creating account…");
    UI.clearMessage(DOM.authMessage);

    try {
      await Http.post(CONFIG.ENDPOINTS.register, { username, password });

      // On success, switch to login tab and guide the user.
      UI.showMessage(
        DOM.authMessage,
        "Account created! You can now sign in.",
        "success",
      );

      DOM.regUsername.value = "";
      DOM.regPassword.value = "";

      // Programmatically activate the login tab.
      switchTab("login-panel");
    } catch (err) {
      UI.showMessage(DOM.authMessage, err.message, "error");
    } finally {
      restore();
    }
  },

  handleLogout() {
    // Logout is a pure client-side operation in a stateless JWT system.
    //
    // WHY: The server holds NO session state. There is nothing to invalidate
    // server-side. The token remains cryptographically valid until its 'exp'
    // timestamp — we simply stop sending it.
    //
    // INTERVIEW FOLLOW-UP — "What if you need true server-side invalidation?"
    // You need a token denylist (a DB table or Redis set of revoked token IDs).
    // On every request, after verifying the JWT, you check if its 'jti'
    // (JWT ID claim) is in the denylist. This reintroduces statefulness
    // but gives you immediate revocation capability (for logout, ban, etc.).
    // The trade-off is one extra DB/cache lookup per authenticated request.
    TokenStore.remove();
    this.showAuthView();
    UI.clearMessage(DOM.dashMessage);
  },

  // ── BOOTSTRAP ──────────────────────────────────────────────
  // Entry point. Called once when the DOM is ready.
  init() {
    this.bindEvents();

    // Check if a token exists from a previous session.
    // If it does, try to restore the dashboard instead of showing the login.
    const existingToken = TokenStore.get();
    if (existingToken && !TokenStore.isExpiredLocally(existingToken)) {
      this.loadDashboard();
    } else {
      this.showAuthView();
    }
  },

  // ── EVENT BINDING ──────────────────────────────────────────
  // All event listeners registered in one place.
  // WHY: Scattered addEventListener calls throughout the file make it hard
  // to reason about what responds to what. Centralising them here means
  // you can read the full interaction model in one glance.
  bindEvents() {
    // Button clicks
    DOM.loginBtn.addEventListener("click", () => this.handleLogin());
    DOM.registerBtn.addEventListener("click", () => this.handleRegister());
    DOM.logoutBtn.addEventListener("click", () => this.handleLogout());

    // Allow Enter key to submit forms — standard UX expectation.
    // keydown fires before the browser's default action, which is what we want.
    DOM.loginPassword.addEventListener("keydown", (e) => {
      if (e.key === "Enter") this.handleLogin();
    });
    DOM.regPassword.addEventListener("keydown", (e) => {
      if (e.key === "Enter") this.handleRegister();
    });

    // Tab switching — delegates to the shared switchTab() function.
    DOM.tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        switchTab(tab.dataset.target);
        UI.clearMessage(DOM.authMessage);
      });
    });
  },
};

// ═══════════════════════════════════════════════════════════════
// SECTION 7 — TAB SWITCHER (Standalone utility)
// ═══════════════════════════════════════════════════════════════

// Kept outside the App object because it's a pure UI utility with
// no dependency on application state.
function switchTab(targetPanelId) {
  // Deactivate all tabs and panels.
  DOM.tabs.forEach((t) => t.classList.remove("active"));
  document
    .querySelectorAll(".form-panel")
    .forEach((p) => p.classList.remove("active"));

  // Activate the target tab button and its corresponding panel.
  // We find the tab whose data-target matches the requested panel.
  const activeTab = [...DOM.tabs].find(
    (t) => t.dataset.target === targetPanelId,
  );
  if (activeTab) activeTab.classList.add("active");

  const activePanel = document.getElementById(targetPanelId);
  if (activePanel) activePanel.classList.add("active");
}

// ═══════════════════════════════════════════════════════════════
// SECTION 8 — ENTRY POINT
// ═══════════════════════════════════════════════════════════════

// DOMContentLoaded fires when the HTML is fully parsed but before
// images and stylesheets finish loading. It's the right event for
// JS that manipulates the DOM — it's faster than 'load'.
//
// WHY NOT just call App.init() directly at the bottom of the file?
// If this <script> tag were in <head> (not at the end of <body>),
// the DOM elements wouldn't exist yet. DOMContentLoaded is the
// safe, position-independent way to initialise.
document.addEventListener("DOMContentLoaded", () => App.init());
