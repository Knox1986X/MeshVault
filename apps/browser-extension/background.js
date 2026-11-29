(function () {
  "use strict";

  const extApi = globalThis.browser ?? globalThis.chrome;
  const NATIVE_HOST = "ai.meshvault.host";
  const pendingCaptureByTab = new Map();

  async function sendNative(payload) {
    try {
      const maybePromise = extApi.runtime.sendNativeMessage(NATIVE_HOST, payload);
      if (maybePromise && typeof maybePromise.then === "function") {
        return await maybePromise;
      }
      return await new Promise((resolve) => {
        extApi.runtime.sendNativeMessage(NATIVE_HOST, payload, (resp) => {
          const err = extApi.runtime.lastError;
          if (err) {
            resolve({ ok: false, unlocked: false, error: err.message });
          } else {
            resolve(resp || { ok: false, unlocked: false, error: "Empty native response" });
          }
        });
      });
    } catch (err) {
      return {
        ok: false,
        unlocked: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async function getSettings() {
    const res = await extApi.storage.local.get({
      passkeyInterceptorEnabled: true,
      inlinePillEnabled: true,
    });
    return res;
  }

  function originFromUrl(urlStr) {
    try {
      return new URL(urlStr).origin;
    } catch (_err) {
      return "";
    }
  }

  extApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    (async () => {
      if (!msg || typeof msg.type !== "string") {
        sendResponse({ ok: false, fallback: true });
        return;
      }

      const settings = await getSettings();
      const tabUrl = sender?.tab?.url || msg.tabUrl || "";
      const tabOrigin = originFromUrl(tabUrl);

      if (msg.type === "PASSKEY_CREATE") {
        if (!settings.passkeyInterceptorEnabled || !tabOrigin) {
          sendResponse({ ok: false, fallback: true });
          return;
        }
        const status = await sendNative({ type: "status" });
        if (!status.ok || !status.unlocked) {
          sendResponse({ ok: false, fallback: true });
          return;
        }
        const res = await sendNative({
          type: "passkey_create",
          origin: tabOrigin,
          request_json: msg.requestJson,
        });
        if (res.ok && res.webauthn_json) {
          sendResponse({ ok: true, fallback: false, webauthnJson: res.webauthn_json });
        } else {
          sendResponse({
            ok: false,
            fallback: false,
            error: res.error || "Passkey creation rejected",
          });
        }
        return;
      }

      if (msg.type === "PASSKEY_GET") {
        if (!settings.passkeyInterceptorEnabled || !tabOrigin) {
          sendResponse({ ok: false, fallback: true });
          return;
        }
        let parsed = {};
        try {
          parsed = JSON.parse(msg.requestJson || "{}");
        } catch (_e) {}
        const allowIds = Array.isArray(parsed.allowCredentials)
          ? parsed.allowCredentials.map((c) => c.id).filter(Boolean)
          : [];

        const listRes = await sendNative({
          type: "passkey_list",
          origin: tabOrigin,
          rp_id: parsed.rpId ?? null,
          allow_credential_ids: allowIds,
        });
        if (!listRes.ok || !listRes.unlocked || !Array.isArray(listRes.passkeys) || listRes.passkeys.length === 0) {
          sendResponse({ ok: false, fallback: true });
          return;
        }

        const assertRes = await sendNative({
          type: "passkey_get",
          origin: tabOrigin,
          request_json: msg.requestJson,
          secret_id: listRes.passkeys[0].id,
        });
        if (assertRes.ok && assertRes.webauthn_json) {
          sendResponse({ ok: true, fallback: false, webauthnJson: assertRes.webauthn_json });
        } else {
          sendResponse({
            ok: false,
            fallback: false,
            error: assertRes.error || "Passkey assertion failed",
          });
        }
        return;
      }

      if (msg.type === "INLINE_QUERY_MATCHES") {
        if (!settings.inlinePillEnabled || !tabUrl) {
          sendResponse({ ok: false, matches: [] });
          return;
        }
        const res = await sendNative({ type: "get_matches", url: tabUrl });
        sendResponse(res);
        return;
      }

      if (msg.type === "INLINE_FILL_ENTRY") {
        if (!tabUrl) {
          sendResponse({ ok: false });
          return;
        }
        const res = await sendNative({
          type: "fill_credentials",
          entry_id: msg.entryId,
          url: tabUrl,
        });
        sendResponse(res);
        return;
      }

      if (msg.type === "CAPTURE_SUBMITTED_FORM") {
        if (sender?.tab?.id != null && tabUrl) {
          pendingCaptureByTab.set(sender.tab.id, {
            url: tabUrl,
            title: msg.title || "",
            username: msg.username || "",
            password: msg.password || "",
          });
        }
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "POPUP_NATIVE") {
        const res = await sendNative(msg.payload);
        sendResponse(res);
        return;
      }

      if (msg.type === "POPUP_GET_PENDING_SAVE") {
        const cap = pendingCaptureByTab.get(msg.tabId) || null;
        sendResponse({ capture: cap });
        return;
      }

      if (msg.type === "POPUP_CLEAR_PENDING_SAVE") {
        pendingCaptureByTab.delete(msg.tabId);
        sendResponse({ ok: true });
        return;
      }

      sendResponse({ ok: false, error: "Unknown action" });
    })();
    return true;
  });
})();
