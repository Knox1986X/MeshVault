(function () {
  "use strict";

  const extApi = globalThis.browser ?? globalThis.chrome;

  function sendRuntime(msg) {
    return new Promise((resolve) => {
      try {
        const ret = extApi.runtime.sendMessage(msg, (resp) => {
          resolve(resp);
        });
        if (ret && typeof ret.then === "function") {
          ret.then(resolve).catch(() => resolve({ fallback: true }));
        }
      } catch (_err) {
        resolve({ fallback: true });
      }
    });
  }

  // Forward page WebAuthn requests from MAIN world to background service worker
  window.addEventListener("message", async (event) => {
    if (event.source !== window || !event.data || event.data.__mvType !== "MV_WEBAUTHN_REQ") {
      return;
    }
    const { requestId, action, requestJson } = event.data;
    const resp = await sendRuntime({ type: action, requestJson });
    window.postMessage(
      {
        __mvType: "MV_WEBAUTHN_RESP",
        requestId,
        ok: Boolean(resp && resp.ok),
        fallback: resp ? Boolean(resp.fallback) : true,
        error: resp?.error ?? null,
        webauthnJson: resp?.webauthnJson ?? null,
      },
      "*"
    );
  });

  function setNativeInputValue(input, value) {
    const proto = window.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) {
      desc.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && el.offsetParent !== null;
  }

  function findCredentialFields(anchor) {
    const form = anchor?.closest?.("form") || document;
    const pwInputs = Array.from(form.querySelectorAll('input[type="password"]')).filter(isVisible);
    const allPw =
      pwInputs.length > 0
        ? pwInputs
        : Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
    const pwField = allPw[0] || null;

    const userCandidates = Array.from(
      form.querySelectorAll(
        'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[name*="email" i], input[name*="login" i], input[type="text"]'
      )
    ).filter((el) => isVisible(el) && el !== pwField);
    const userField = userCandidates[0] || null;

    const otpField =
      Array.from(
        document.querySelectorAll(
          'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="2fa" i], input[name*="code" i]'
        )
      ).find(isVisible) || null;

    return { userField, pwField, otpField };
  }

  function applyAutofill(payload) {
    const { userField, pwField, otpField } = findCredentialFields(document.activeElement);
    let filledAny = false;
    if (userField && payload.username) {
      setNativeInputValue(userField, payload.username);
      filledAny = true;
    }
    if (pwField && payload.password) {
      setNativeInputValue(pwField, payload.password);
      filledAny = true;
    }
    if (otpField && payload.totp_code) {
      setNativeInputValue(otpField, payload.totp_code);
      filledAny = true;
    }
    return filledAny;
  }

  // Inline quick-fill floating pill for focused password / username inputs
  let pillEl = null;
  let pillTarget = null;

  function removePill() {
    if (pillEl) {
      pillEl.remove();
      pillEl = null;
      pillTarget = null;
    }
  }

  async function maybeShowInlinePill(target) {
    if (!target || target.tagName !== "INPUT") return;
    const isPw = target.type === "password";
    const isUser =
      target.autocomplete === "username" ||
      target.type === "email" ||
      /user|login|email/i.test(target.name || target.id || "");
    if (!isPw && !isUser) return;

    const res = await sendRuntime({ type: "INLINE_QUERY_MATCHES" });
    if (!res || !res.ok || !Array.isArray(res.matches) || res.matches.length === 0) {
      removePill();
      return;
    }

    removePill();
    pillTarget = target;
    const rect = target.getBoundingClientRect();
    const host = document.createElement("div");
    host.id = "__meshvault_inline_pill";
    Object.assign(host.style, {
      position: "fixed",
      left: `${Math.max(8, Math.min(window.innerWidth - 260, rect.left))}px`,
      top: `${Math.min(window.innerHeight - 56, rect.bottom + 4)}px`,
      zIndex: "2147483647",
      background: "#111825",
      color: "#e8eef7",
      border: "1px solid rgba(16, 185, 129, 0.55)",
      borderRadius: "10px",
      padding: "6px 10px",
      fontFamily: "system-ui, -apple-system, sans-serif",
      fontSize: "12px",
      boxShadow: "0 10px 28px rgba(0, 0, 0, 0.45)",
      display: "flex",
      flexDirection: "column",
      gap: "4px",
      minWidth: "220px",
    });

    for (const item of res.matches.slice(0, 3)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = `MeshVault: ${item.username || item.title}${item.totp_code ? " (2FA)" : ""}`;
      Object.assign(btn.style, {
        background: "#172032",
        color: "#34d399",
        border: "1px solid #233047",
        borderRadius: "7px",
        padding: "6px 8px",
        cursor: "pointer",
        textAlign: "left",
        fontSize: "12px",
        fontWeight: "600",
      });
      btn.addEventListener("mousedown", async (ev) => {
        ev.preventDefault();
        const filled = await sendRuntime({ type: "INLINE_FILL_ENTRY", entryId: item.id });
        if (filled && filled.ok && filled.filled) {
          applyAutofill(filled.filled);
        }
        removePill();
      });
      host.appendChild(btn);
    }

    document.documentElement.appendChild(host);
    pillEl = host;
  }

  document.addEventListener("focusin", (e) => {
    void maybeShowInlinePill(e.target);
  });

  document.addEventListener("click", (e) => {
    if (pillEl && e.target !== pillTarget && !pillEl.contains(e.target)) {
      removePill();
    }
  });

  // Capture non-empty login submit transiently in background session memory so popup offers quick save
  document.addEventListener(
    "submit",
    (e) => {
      const form = e.target;
      const { userField, pwField } = findCredentialFields(form);
      if (pwField && pwField.value) {
        void sendRuntime({
          type: "CAPTURE_SUBMITTED_FORM",
          title: document.title || window.location.hostname,
          username: userField ? userField.value : "",
          password: pwField.value,
        });
      }
    },
    true
  );

  extApi.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === "DO_PAGE_AUTOFILL" && msg.credential) {
      const ok = applyAutofill(msg.credential);
      sendResponse({ ok });
      return true;
    }
    if (msg && msg.type === "READ_PAGE_FIELDS") {
      const { userField, pwField } = findCredentialFields(document.activeElement);
      sendResponse({
        title: document.title || window.location.hostname,
        username: userField ? userField.value : "",
        hasPasswordField: Boolean(pwField),
        password: pwField ? pwField.value : "",
      });
      return true;
    }
    return false;
  });
})();
