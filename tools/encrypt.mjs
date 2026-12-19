// Encrypt a briefing audio file for the player.
// Usage: node tools/encrypt.mjs <input.m4a> <output.enc> <password-file> [--expires <time>]
//   --expires: when the briefing deletes itself, with a timezone, e.g. 2026-12-20T18:00+01:00.
//   Without it the briefing never expires.
//   --keep-id <old.enc>: reuse the old file's ID (its salt), to bring a briefing back or move its delete
//   time later. With the same password, his phone keeps the saved password and position (unless the
//   old time already passed and wiped them: then he types the password once more). A fresh IV is used.
// The password file holds the password on its first line; keep it out of git (_private/).
// Format of the output: "BRF2" | expiry (8 bytes, ms since 1970, big-endian, 0 = never) | salt (16) | iv (12)
// | AES-256-GCM ciphertext with tag. The first 12 bytes are the GCM additional data, so a changed
// expiry makes decryption fail. The player still reads the older "BRF1" files (no expiry field).
// The key comes from PBKDF2-SHA-256 with ITER iterations; index.html must use the same numbers.
import { readFileSync, writeFileSync } from "node:fs";
import { webcrypto as crypto } from "node:crypto";

const ITER = 310000;
const args = process.argv.slice(2);
let expires = 0;
const ei = args.indexOf("--expires");
if (ei >= 0) {
  const s = args[ei + 1] || "";
  if (!/(Z|[+-]\d\d:?\d\d)$/.test(s)) { console.error("--expires needs a time with a timezone, e.g. 2026-12-20T18:00+01:00"); process.exit(1); }
  expires = Date.parse(s);
  if (!Number.isFinite(expires)) { console.error("Could not read the --expires time: " + s); process.exit(1); }
  if (expires <= Date.now()) { console.error("The --expires time is in the past."); process.exit(1); }
  args.splice(ei, 2);
}
let keepSalt = null;
const ki = args.indexOf("--keep-id");
if (ki >= 0) {
  const old = readFileSync(args[ki + 1] || "");
  const magic = old.toString("latin1", 0, 4);
  const at = magic === "BRF2" ? 12 : magic === "BRF1" ? 4 : -1;
  if (at < 0) { console.error("--keep-id needs an existing briefing .enc file."); process.exit(1); }
  keepSalt = new Uint8Array(old.subarray(at, at + 16));
  args.splice(ki, 2);
}
const [inp, out, pwFile] = args;
if (!inp || !out || !pwFile) {
  console.error("Usage: node tools/encrypt.mjs <input.m4a> <output.enc> <password-file> [--expires <time>]");
  process.exit(1);
}
const password = readFileSync(pwFile, "utf8").split("\n")[0].trim();
if (password.length < 16) { console.error("Passphrase must be at least 16 characters."); process.exit(1); }

const head = new Uint8Array(12);
head.set(new TextEncoder().encode("BRF2"));
new DataView(head.buffer).setBigUint64(4, BigInt(expires));
const salt = keepSalt || crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey(
  { name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" },
  base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const plain = readFileSync(inp);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: head }, key, plain));
writeFileSync(out, Buffer.concat([head, salt, iv, ct]));
if (keepSalt) console.log("Same ID as before: " + Buffer.from(salt.subarray(0, 8)).toString("hex"));
console.log(`Encrypted ${plain.length} bytes -> ${out} (${ct.length + 40} bytes), ` +
  (expires ? "deletes itself at " + new Date(expires).toISOString() : "never expires"));
