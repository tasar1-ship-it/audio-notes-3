// Says whether a briefing file has passed its self-destruct time.
// Usage: node tools/expired.mjs <briefing.enc>
// Exit code 0 = expired (delete it), 1 = not expired, no expiry set, or no such file.
import { openSync, readSync, existsSync } from "node:fs";

const f = process.argv[2];
if (!f || !existsSync(f)) { console.log("No briefing file."); process.exit(1); }
const head = Buffer.alloc(12);
readSync(openSync(f, "r"), head, 0, 12, 0);
if (head.toString("latin1", 0, 4) !== "BRF2") { console.log("Older format, no expiry."); process.exit(1); }
const exp = Number(head.readBigUInt64BE(4));
if (!exp) { console.log("No expiry set."); process.exit(1); }
const left = exp - Date.now();
console.log(`Expiry ${new Date(exp).toISOString()}: ` + (left <= 0 ? "passed." : `${Math.round(left / 60000)} minutes left.`));
process.exit(left <= 0 ? 0 : 1);
