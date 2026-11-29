import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const codec = require("../lib/webauthn_codec.js");

const extDir = path.resolve(import.meta.dirname, "..");

test("Chromium and Firefox MV3 manifests are valid and consistent", () => {
  const chromeManifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
  const ffManifest = JSON.parse(
    fs.readFileSync(path.join(extDir, "manifest.firefox.json"), "utf8")
  );

  assert.equal(chromeManifest.manifest_version, 3);
  assert.equal(ffManifest.manifest_version, 3);
  assert.equal(chromeManifest.background.service_worker, "background.js");
  assert.equal(chromeManifest.background.scripts, undefined);
  assert.deepEqual(ffManifest.background.scripts, ["background.js"]);
  assert.equal(ffManifest.browser_specific_settings.gecko.id, "meshvault@meshvault.ai");

  for (const m of [chromeManifest, ffManifest]) {
    assert.ok(m.permissions.includes("nativeMessaging"));
    for (const sz of ["16", "48", "128"]) {
      assert.ok(fs.existsSync(path.join(extDir, m.icons[sz])));
    }
    for (const cs of m.content_scripts) {
      for (const jsFile of cs.js) {
        assert.ok(fs.existsSync(path.join(extDir, jsFile)), `Missing ${jsFile}`);
      }
    }
  }
});

test("WebAuthn Base64URL and PublicKeyCredential serialization round-trip", () => {
  const rawChallenge = new Uint8Array([1, 2, 3, 250, 251, 252]).buffer;
  const userId = new Uint8Array([10, 20, 30, 40]);

  const createPayload = codec.serializeCreateOptions({
    rp: { id: "github.com", name: "GitHub" },
    user: { id: userId, name: "knox", displayName: "Knox" },
    challenge: rawChallenge,
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    excludeCredentials: [{ type: "public-key", id: new Uint8Array([9, 8, 7]) }],
  });

  assert.equal(createPayload.challenge, codec.bytesToBase64Url(rawChallenge));
  assert.equal(createPayload.user.id, codec.bytesToBase64Url(userId));
  assert.equal(createPayload.excludeCredentials[0].id, codec.bytesToBase64Url(new Uint8Array([9, 8, 7])));

  const regCred = codec.deserializeRegistrationResponse({
    id: "cred123",
    rawId: codec.bytesToBase64Url(new Uint8Array([7, 7, 7])),
    type: "public-key",
    response: {
      clientDataJSON: codec.bytesToBase64Url(new TextEncoder().encode("{}")),
      attestationObject: codec.bytesToBase64Url(new Uint8Array([0xa3])),
      authenticatorData: codec.bytesToBase64Url(new Uint8Array([1, 2, 3])),
      publicKey: codec.bytesToBase64Url(new Uint8Array([0x30, 0x59])),
      publicKeyAlgorithm: -7,
      transports: ["internal", "hybrid"],
    },
  });

  assert.equal(regCred.id, "cred123");
  assert.ok(regCred.rawId instanceof ArrayBuffer);
  assert.equal(new Uint8Array(regCred.rawId)[0], 7);
  assert.equal(regCred.response.getPublicKeyAlgorithm(), -7);
  assert.deepEqual(regCred.response.getTransports(), ["internal", "hybrid"]);
  assert.equal(new Uint8Array(regCred.response.getAuthenticatorData()).length, 3);
  assert.equal(new Uint8Array(regCred.response.getPublicKey()).length, 2);

  const assertCred = codec.deserializeAssertionResponse({
    id: "cred123",
    rawId: codec.bytesToBase64Url(new Uint8Array([7, 7, 7])),
    type: "public-key",
    response: {
      clientDataJSON: codec.bytesToBase64Url(new TextEncoder().encode("{}")),
      authenticatorData: codec.bytesToBase64Url(new Uint8Array(37)),
      signature: codec.bytesToBase64Url(new Uint8Array([0x30, 0x44])),
      userHandle: codec.bytesToBase64Url(userId),
    },
  });

  assert.equal(new Uint8Array(assertCred.response.authenticatorData).length, 37);
  assert.equal(new Uint8Array(assertCred.response.userHandle).length, 4);
  assert.equal(assertCred.toJSON().id, "cred123");
});
