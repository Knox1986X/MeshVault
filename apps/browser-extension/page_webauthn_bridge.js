(function () {
  "use strict";

  if (!navigator.credentials || typeof navigator.credentials.create !== "function") {
    return;
  }

  const codec = globalThis.MeshVaultCodec;
  if (!codec) return;

  const nativeCreate = navigator.credentials.create.bind(navigator.credentials);
  const nativeGet = navigator.credentials.get.bind(navigator.credentials);

  let seq = 0;
  const pending = new Map();

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.__mvType !== "MV_WEBAUTHN_RESP") {
      return;
    }
    const entry = pending.get(event.data.requestId);
    if (!entry) return;
    pending.delete(event.data.requestId);
    entry.resolve(event.data);
  });

  function callContentBridge(action, requestObj) {
    return new Promise((resolve) => {
      const requestId = `mv_${Date.now()}_${++seq}`;
      const timer = window.setTimeout(() => {
        pending.delete(requestId);
        resolve({ fallback: true, error: "timeout" });
      }, 10000);

      pending.set(requestId, {
        resolve: (payload) => {
          window.clearTimeout(timer);
          resolve(payload);
        },
      });

      window.postMessage(
        {
          __mvType: "MV_WEBAUTHN_REQ",
          requestId,
          action,
          requestJson: JSON.stringify(requestObj),
        },
        "*"
      );
    });
  }

  navigator.credentials.create = async function meshvaultCreate(options) {
    if (!options || !options.publicKey) {
      return nativeCreate(options);
    }
    try {
      const serialized = codec.serializeCreateOptions(options.publicKey);
      const res = await callContentBridge("PASSKEY_CREATE", serialized);
      if (res && res.ok && res.webauthnJson) {
        return codec.deserializeRegistrationResponse(res.webauthnJson);
      }
      if (res && !res.fallback && res.error) {
        throw new DOMException(res.error, "NotAllowedError");
      }
    } catch (err) {
      if (err instanceof DOMException) throw err;
    }
    return nativeCreate(options);
  };

  navigator.credentials.get = async function meshvaultGet(options) {
    if (!options || !options.publicKey) {
      return nativeGet(options);
    }
    if (options.mediation === "conditional") {
      return nativeGet(options);
    }
    try {
      const serialized = codec.serializeGetOptions(options.publicKey);
      const res = await callContentBridge("PASSKEY_GET", serialized);
      if (res && res.ok && res.webauthnJson) {
        return codec.deserializeAssertionResponse(res.webauthnJson);
      }
      if (res && !res.fallback && res.error) {
        throw new DOMException(res.error, "NotAllowedError");
      }
    } catch (err) {
      if (err instanceof DOMException) throw err;
    }
    return nativeGet(options);
  };
})();
