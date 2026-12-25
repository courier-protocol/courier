// Opens a sealed message with the crypto module of Node.js only. A second implementation of the
// format, and an example for a receiver. HPKE mode Auth, RFC 9180.
//   node receiver.mjs <private key> <public key of the device> <device> <path> <message>  (hex)
import { createDecipheriv, createECDH, createHash, createHmac } from "node:crypto";

const text = (s) => Buffer.from(s, "utf8"), cat = Buffer.concat;
const i2 = (n) => Buffer.from([n >> 8, n & 255]);
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const extract = (suite, salt, label, ikm) =>
  hmac(salt.length ? salt : Buffer.alloc(32), cat([text("HPKE-v1"), suite, text(label), ikm]));
function expand(suite, prk, label, info, len) {
  // One block is enough: no output is longer than 32 bytes.
  return hmac(prk, cat([i2(len), text("HPKE-v1"), suite, text(label), info, Buffer.from([1])])).subarray(0, len);
}

export function open({ privateKey, devicePublicKey, device, path, message }) {
  if (message.length < 94 || message[0] !== 1) throw new Error("not a sealed message of version 1");
  const own = createECDH("prime256v1");
  own.setPrivateKey(privateKey);
  const receiver = own.getPublicKey();
  if (!createHash("sha256").update(receiver).digest().subarray(0, 4).equals(message.subarray(1, 5)))
    throw new Error("the message is for another key");
  const enc = message.subarray(13, 78), body = message.subarray(78, -16), tag = message.subarray(-16);

  const kem = cat([text("KEM"), i2(0x10)]);
  const dh = cat([own.computeSecret(enc), own.computeSecret(devicePublicKey)]);
  const shared = expand(kem, extract(kem, Buffer.alloc(0), "eae_prk", dh), "shared_secret",
    cat([enc, receiver, devicePublicKey]), 32);

  const suite = cat([text("HPKE"), i2(0x10), i2(1), i2(1)]), none = Buffer.alloc(0);
  const context = cat([Buffer.from([2]), extract(suite, none, "psk_id_hash", none),
    extract(suite, none, "info_hash", text("courier-seal v1"))]);
  const secret = extract(suite, shared, "secret", none);
  const key = expand(suite, secret, "key", context, 16), nonce = expand(suite, secret, "base_nonce", context, 12);

  const d = createDecipheriv("aes-128-gcm", key, nonce, { authTagLength: 16 });
  d.setAAD(cat([message.subarray(0, 13), Buffer.from([1]), device, text(path)]));
  d.setAuthTag(tag);
  const content = cat([d.update(body), d.final()]);
  // The caller refuses a number that it accepted before from this device.
  return { number: message.readBigUInt64BE(5), content };
}

if (process.argv[1] === import.meta.filename) {
  const [privateKey, devicePublicKey, device, path, message] = process.argv.slice(2);
  const h = (s) => Buffer.from(s, "hex");
  const r = open({ privateKey: h(privateKey), devicePublicKey: h(devicePublicKey), device: h(device), path, message: h(message) });
  console.log(`${r.number} ${r.content}`);
}
