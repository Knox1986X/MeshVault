(function (root) {
  "use strict";

  function toUint8Array(bufOrView) {
    if (!bufOrView) return new Uint8Array(0);
    if (bufOrView instanceof Uint8Array) return bufOrView;
    if (bufOrView instanceof ArrayBuffer) return new Uint8Array(bufOrView);
    if (ArrayBuffer.isView(bufOrView)) {
      return new Uint8Array(bufOrView.buffer, bufOrView.byteOffset, bufOrView.byteLength);
    }
    throw new TypeError("Expected BufferSource");
  }

  function bytesToBase64Url(input) {
    const bytes = toUint8Array(input);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64UrlToArrayBuffer(b64u) {
    const clean = String(b64u).replace(/-/g, "+").replace(/_/g, "/");
    const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function serializeCreateOptions(publicKey) {
    return {
      rp: {
        id: publicKey.rp?.id ?? undefined,
        name: publicKey.rp?.name ?? "",
      },
      user: {
        id: bytesToBase64Url(publicKey.user.id),
        name: publicKey.user?.name ?? "",
        displayName: publicKey.user?.displayName ?? "",
      },
      challenge: bytesToBase64Url(publicKey.challenge),
      pubKeyCredParams: Array.isArray(publicKey.pubKeyCredParams)
        ? publicKey.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg }))
        : [{ type: "public-key", alg: -7 }],
      excludeCredentials: Array.isArray(publicKey.excludeCredentials)
        ? publicKey.excludeCredentials.map((c) => ({
            type: c.type || "public-key",
            id: bytesToBase64Url(c.id),
          }))
        : [],
    };
  }

  function serializeGetOptions(publicKey) {
    return {
      challenge: bytesToBase64Url(publicKey.challenge),
      rpId: publicKey.rpId ?? undefined,
      allowCredentials: Array.isArray(publicKey.allowCredentials)
        ? publicKey.allowCredentials.map((c) => ({
            type: c.type || "public-key",
            id: bytesToBase64Url(c.id),
          }))
        : [],
    };
  }

  function deserializeRegistrationResponse(rawJson) {
    const raw = typeof rawJson === "string" ? JSON.parse(rawJson) : rawJson;
    const clientDataBuf = base64UrlToArrayBuffer(raw.response.clientDataJSON);
    const attObjBuf = base64UrlToArrayBuffer(raw.response.attestationObject);
    const authDataBuf = raw.response.authenticatorData
      ? base64UrlToArrayBuffer(raw.response.authenticatorData)
      : new ArrayBuffer(0);
    const spkiBuf = raw.response.publicKey
      ? base64UrlToArrayBuffer(raw.response.publicKey)
      : null;
    const transports = Array.isArray(raw.response.transports)
      ? raw.response.transports
      : ["internal", "hybrid"];

    return {
      id: raw.id,
      rawId: base64UrlToArrayBuffer(raw.rawId),
      type: "public-key",
      authenticatorAttachment: raw.authenticatorAttachment || "platform",
      response: {
        clientDataJSON: clientDataBuf,
        attestationObject: attObjBuf,
        getTransports: () => transports.slice(),
        getAuthenticatorData: () => authDataBuf,
        getPublicKey: () => spkiBuf,
        getPublicKeyAlgorithm: () => raw.response.publicKeyAlgorithm ?? -7,
      },
      getClientExtensionResults: () => raw.clientExtensionResults || {},
      toJSON: () => raw,
    };
  }

  function deserializeAssertionResponse(rawJson) {
    const raw = typeof rawJson === "string" ? JSON.parse(rawJson) : rawJson;
    const clientDataBuf = base64UrlToArrayBuffer(raw.response.clientDataJSON);
    const authDataBuf = base64UrlToArrayBuffer(raw.response.authenticatorData);
    const sigBuf = base64UrlToArrayBuffer(raw.response.signature);
    const userHandleBuf = raw.response.userHandle
      ? base64UrlToArrayBuffer(raw.response.userHandle)
      : null;

    return {
      id: raw.id,
      rawId: base64UrlToArrayBuffer(raw.rawId),
      type: "public-key",
      authenticatorAttachment: raw.authenticatorAttachment || "platform",
      response: {
        clientDataJSON: clientDataBuf,
        authenticatorData: authDataBuf,
        signature: sigBuf,
        userHandle: userHandleBuf,
      },
      getClientExtensionResults: () => raw.clientExtensionResults || {},
      toJSON: () => raw,
    };
  }

  const api = {
    bytesToBase64Url,
    base64UrlToArrayBuffer,
    serializeCreateOptions,
    serializeGetOptions,
    deserializeRegistrationResponse,
    deserializeAssertionResponse,
  };

  root.MeshVaultCodec = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
