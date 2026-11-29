(function () {
  "use strict";

  const extApi = globalThis.browser ?? globalThis.chrome;

  const statusLine = document.getElementById("statusLine");
  const lockBtn = document.getElementById("lockBtn");
  const extIdText = document.getElementById("extIdText");
  const copyExtIdBtn = document.getElementById("copyExtIdBtn");
  const errorCard = document.getElementById("errorCard");
  const passkeyToggle = document.getElementById("passkeyToggle");
  const pillToggle = document.getElementById("pillToggle");
  const siteLabel = document.getElementById("siteLabel");
  const matchesList = document.getElementById("matchesList");
  const passkeysList = document.getElementById("passkeysList");
  const genPwBtn = document.getElementById("genPwBtn");
  const genPwBox = document.getElementById("genPwBox");
  const readFormBtn = document.getElementById("readFormBtn");
  const saveForm = document.getElementById("saveForm");
  const saveTitle = document.getElementById("saveTitle");
  const saveUser = document.getElementById("saveUser");
  const savePass = document.getElementById("savePass");
  const toastEl = document.getElementById("toast");

  let activeTab = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.style.display = "block";
    window.setTimeout(() => {
      toastEl.style.display = "none";
    }, 2800);
  }

  function sendRuntime(msg) {
    return new Promise((resolve) => {
      const ret = extApi.runtime.sendMessage(msg, (resp) => resolve(resp));
      if (ret && typeof ret.then === "function") {
        ret.then(resolve).catch((err) => resolve({ ok: false, error: String(err) }));
      }
    });
  }

  async function callNative(payload) {
    return sendRuntime({ type: "POPUP_NATIVE", payload });
  }

  async function queryActiveTab() {
    const tabs = await extApi.tabs.query({ active: true, currentWindow: true });
    return tabs[0] || null;
  }

  function sendToTab(tabId, msg) {
    return new Promise((resolve) => {
      try {
        const ret = extApi.tabs.sendMessage(tabId, msg, (resp) => resolve(resp));
        if (ret && typeof ret.then === "function") {
          ret.then(resolve).catch(() => resolve(null));
        }
      } catch (_err) {
        resolve(null);
      }
    });
  }

  async function refresh() {
    extIdText.textContent = extApi.runtime.id || "unknown";
    const prefs = await extApi.storage.local.get({
      passkeyInterceptorEnabled: true,
      inlinePillEnabled: true,
    });
    passkeyToggle.checked = Boolean(prefs.passkeyInterceptorEnabled);
    pillToggle.checked = Boolean(prefs.inlinePillEnabled);

    activeTab = await queryActiveTab();
    const pageUrl = activeTab?.url || "";
    try {
      siteLabel.textContent = pageUrl ? new URL(pageUrl).hostname : "No active site";
    } catch (_e) {
      siteLabel.textContent = "Browser Page";
    }

    const status = await callNative({ type: "status" });
    if (!status || !status.ok) {
      statusLine.textContent = "Native Host offline";
      errorCard.style.display = "block";
      errorCard.textContent =
        status?.error ||
        "Install Browser Native Messaging Hosts in MeshVault Desktop (Browser & Passkeys tab) or run 'meshvault browser install --chrome-id <ID>'.";
      lockBtn.style.display = "none";
      matchesList.innerHTML = "";
      passkeysList.innerHTML = "";
      return;
    }

    if (!status.unlocked) {
      statusLine.textContent = "Vault locked";
      errorCard.style.display = "block";
      errorCard.textContent = "Unlock MeshVault Desktop (or 'meshvault browser serve') to enable autofill & Passkeys.";
      lockBtn.style.display = "none";
      matchesList.innerHTML = "";
      passkeysList.innerHTML = "";
      return;
    }

    errorCard.style.display = "none";
    lockBtn.style.display = "inline-block";
    statusLine.textContent = `Unlocked • ${status.device_name || "MeshVault"} (${status.secret_count ?? 0} items)`;

    if (activeTab?.id != null) {
      const cap = await sendRuntime({ type: "POPUP_GET_PENDING_SAVE", tabId: activeTab.id });
      if (cap?.capture) {
        saveTitle.value = cap.capture.title || siteLabel.textContent;
        saveUser.value = cap.capture.username || "";
        savePass.value = cap.capture.password || "";
      }
    }

    if (!pageUrl || (!pageUrl.startsWith("http://") && !pageUrl.startsWith("https://"))) {
      matchesList.innerHTML = '<div class="sub">Open an http(s) site to match entries.</div>';
      passkeysList.innerHTML = "";
      return;
    }

    const mRes = await callNative({ type: "get_matches", url: pageUrl });
    const logins = (mRes?.matches || []).filter((m) => m.kind !== "Passkey");
    const pks = mRes?.passkeys || [];

    matchesList.innerHTML = "";
    if (logins.length === 0) {
      matchesList.innerHTML = '<div class="sub">No saved passwords for this domain.</div>';
    } else {
      for (const m of logins) {
        const el = document.createElement("div");
        el.className = "item";

        const top = document.createElement("div");
        top.className = "item-top";
        const info = document.createElement("div");
        info.innerHTML = `<strong>${escapeHtml(m.title)}</strong><div class="sub">${escapeHtml(m.username)}</div>`;
        top.appendChild(info);
        if (m.totp_code) {
          const pill = document.createElement("span");
          pill.className = "mono";
          pill.style.color = "#22d3ee";
          pill.textContent = `${m.totp_code} (${m.totp_remaining}s)`;
          top.appendChild(pill);
        }
        el.appendChild(top);

        const acts = document.createElement("div");
        acts.className = "item-actions";
        const fillBtn = document.createElement("button");
        fillBtn.className = "btn primary small";
        fillBtn.textContent = "Autofill";
        fillBtn.addEventListener("click", async () => {
          const filled = await callNative({
            type: "fill_credentials",
            entry_id: m.id,
            url: pageUrl,
          });
          if (filled?.ok && filled.filled && activeTab?.id != null) {
            await sendToTab(activeTab.id, { type: "DO_PAGE_AUTOFILL", credential: filled.filled });
            showToast("Autofilled page!");
          } else {
            showToast(filled?.error || "Autofill failed");
          }
        });
        acts.appendChild(fillBtn);

        const copyBtn = document.createElement("button");
        copyBtn.className = "btn small";
        copyBtn.textContent = "Copy Pass";
        copyBtn.addEventListener("click", async () => {
          const filled = await callNative({
            type: "fill_credentials",
            entry_id: m.id,
            url: pageUrl,
          });
          if (filled?.ok && filled.filled) {
            await navigator.clipboard.writeText(filled.filled.password);
            showToast("Copied password!");
          }
        });
        acts.appendChild(copyBtn);

        if (m.totp_code) {
          const otpBtn = document.createElement("button");
          otpBtn.className = "btn small";
          otpBtn.textContent = "Copy TOTP";
          otpBtn.addEventListener("click", async () => {
            await navigator.clipboard.writeText(m.totp_code);
            showToast("Copied TOTP code!");
          });
          acts.appendChild(otpBtn);
        }

        el.appendChild(acts);
        matchesList.appendChild(el);
      }
    }

    passkeysList.innerHTML = "";
    for (const pk of pks) {
      const el = document.createElement("div");
      el.className = "item";
      el.innerHTML = `<div class="item-top"><div><strong>Passkey: ${escapeHtml(pk.title)}</strong><div class="sub">${escapeHtml(pk.username)} • rpId=${escapeHtml(pk.rp_id)}</div></div><span class="sub mono">#${pk.sign_count}</span></div>`;
      passkeysList.appendChild(el);
    }
  }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  copyExtIdBtn.addEventListener("click", async () => {
    await navigator.clipboard.writeText(extApi.runtime.id || "");
    showToast("Extension ID copied!");
  });

  passkeyToggle.addEventListener("change", async () => {
    await extApi.storage.local.set({ passkeyInterceptorEnabled: passkeyToggle.checked });
    showToast(passkeyToggle.checked ? "WebAuthn Passkeys enabled" : "WebAuthn Passkeys paused");
  });

  pillToggle.addEventListener("change", async () => {
    await extApi.storage.local.set({ inlinePillEnabled: pillToggle.checked });
    showToast(pillToggle.checked ? "Inline pill enabled" : "Inline pill disabled");
  });

  lockBtn.addEventListener("click", async () => {
    await callNative({ type: "lock" });
    await refresh();
  });

  genPwBtn.addEventListener("click", async () => {
    const res = await callNative({ type: "generate_password", length: 24, symbols: true });
    if (res?.ok && res.generated_password) {
      genPwBox.style.display = "block";
      genPwBox.textContent = res.generated_password;
      savePass.value = res.generated_password;
      await navigator.clipboard.writeText(res.generated_password);
      showToast("Generated & copied 24-char password!");
    }
  });

  readFormBtn.addEventListener("click", async () => {
    if (activeTab?.id == null) return;
    const fields = await sendToTab(activeTab.id, { type: "READ_PAGE_FIELDS" });
    if (fields) {
      saveTitle.value = fields.title || siteLabel.textContent;
      saveUser.value = fields.username || "";
      if (fields.password) savePass.value = fields.password;
      showToast("Read current page form fields");
    }
  });

  saveForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pageUrl = activeTab?.url || "";
    if (!pageUrl.startsWith("http")) {
      showToast("Open an http(s) site first");
      return;
    }
    const res = await callNative({
      type: "save_login",
      url: pageUrl,
      title: saveTitle.value,
      username: saveUser.value,
      password: savePass.value,
      totp_secret: null,
    });
    if (res?.ok) {
      if (activeTab?.id != null) {
        await sendRuntime({ type: "POPUP_CLEAR_PENDING_SAVE", tabId: activeTab.id });
      }
      savePass.value = "";
      showToast("Saved to MeshVault!");
      await refresh();
    } else {
      showToast(res?.error || "Failed to save login");
    }
  });

  void refresh();
})();
