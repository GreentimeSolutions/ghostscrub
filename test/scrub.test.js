import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  detectFormat, inspectImage, scrubImage, injectSampleMetadata, stealthFilename, parseExifTiff,
} from "../src/metadata.js";
import { evaluateUsdcReceipt, checkHolder, isValidTrialUsed, makeTrialCookieValue, YOUCOG_THRESHOLD } from "../api/_lib.js";

const tinyJpg = fs.readFileSync("/tmp/tiny.jpg");
const tinyPng = fs.readFileSync("/tmp/tiny.png");
const tinyWebp = fs.readFileSync("/tmp/tiny.webp");

function containsAscii(buf, s) {
  const b = Buffer.from(buf);
  return b.includes(Buffer.from(s, "latin1"));
}

test("sample leaky JPEG exposes GPS, camera, timestamp, software, comment", async () => {
  const leaky = injectSampleMetadata(new Uint8Array(tinyJpg));
  assert.equal(detectFormat(leaky), "jpeg");
  const report = await inspectImage(leaky);
  const labels = report.leaks.map((l) => l.label + " " + l.value + " " + (l.badge || ""));
  const joined = labels.join("\n");
  assert.ok(report.leakCount >= 6, "expected several leaks, got " + report.leakCount + "\n" + joined);
  assert.match(joined, /GPS location/);
  assert.match(joined, /HIGH RISK: Home\/Location GPS Exposed/);
  assert.match(joined, /Pixel 7/);
  assert.match(joined, /2026:12:24 18:42:11/);
  assert.match(joined, /Android HDR\+/);
  assert.match(joined, /Sample Photographer/);
  assert.match(joined, /PX7-DEMO-00421/);
  assert.match(joined, /Embedded EXIF thumbnail/);
  assert.match(joined, /JPEG comment/);
  const gps = report.leaks.find((l) => l.label === "GPS location");
  assert.ok(gps.gps.lat > 37.7 && gps.gps.lat < 37.8, "lat " + gps.gps.lat);
  assert.ok(gps.gps.lon < -122.4 && gps.gps.lon > -122.5, "lon " + gps.gps.lon);
  assert.equal(gps.severity, "high");
});

test("JPEG lossless scrub removes EXIF/GPS/XMP/COM and stays a valid JPEG", async () => {
  const leaky = injectSampleMetadata(new Uint8Array(tinyJpg));
  const clean = scrubImage(leaky).bytes;
  assert.equal(clean[0], 0xff);
  assert.equal(clean[1], 0xd8);
  assert.equal(clean[clean.length - 2], 0xff);
  assert.equal(clean[clean.length - 1], 0xd9);
  assert.equal(containsAscii(clean, "Exif"), false);
  assert.equal(containsAscii(clean, "GPS"), false);
  assert.equal(containsAscii(clean, "http://ns.adobe.com/xap"), false);
  assert.equal(containsAscii(clean, "Pixel 7"), false);
  assert.equal(containsAscii(clean, "Sample Photographer"), false);
  assert.equal(containsAscii(clean, "Demo photo comment"), false);
  const after = await inspectImage(clean);
  assert.equal(after.leakCount, 0, JSON.stringify(after.leaks));
  assert.ok(clean.length < leaky.length);
  // image scan data preserved: SOS marker remains
  assert.ok(Buffer.from(clean).includes(Buffer.from([0xff, 0xda])));
});

function pngChunk(type, data) {
  const len = data.length;
  const out = Buffer.alloc(12 + len);
  out.writeUInt32BE(len, 0);
  out.write(type, 4, 4, "ascii");
  Buffer.from(data).copy(out, 8);
  // CRC left zero; parser does not require valid CRC, but decoders do. Compute CRC.
  const crc = crc32(out.subarray(4, 8 + len));
  out.writeUInt32BE(crc >>> 0, 8 + len);
  return out;
}
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

test("PNG metadata chunks are listed and stripped", async () => {
  const png = Buffer.from(tinyPng);
  // insert tEXt and tIME before IEND
  const iend = png.lastIndexOf(Buffer.from("IEND"));
  const insertAt = iend - 4;
  const text = pngChunk("tEXt", Buffer.from("Author\0Sample Photographer", "latin1"));
  const time = Buffer.alloc(7);
  time.writeUInt16BE(2026, 0); time[2] = 12; time[3] = 24; time[4] = 18; time[5] = 42; time[6] = 11;
  const tIME = pngChunk("tIME", time);
  const leaky = Buffer.concat([png.subarray(0, insertAt), text, tIME, png.subarray(insertAt)]);
  const report = await inspectImage(new Uint8Array(leaky));
  const joined = report.leaks.map((l) => l.label + " " + l.value).join("\n");
  assert.match(joined, /Author/);
  assert.match(joined, /Sample Photographer/);
  assert.match(joined, /PNG timestamp/);
  const clean = scrubImage(new Uint8Array(leaky)).bytes;
  assert.equal(detectFormat(clean), "png");
  assert.equal(containsAscii(clean, "tEXt"), false);
  assert.equal(containsAscii(clean, "tIME"), false);
  assert.equal(containsAscii(clean, "Sample Photographer"), false);
  const after = await inspectImage(clean);
  assert.equal(after.leakCount, 0, JSON.stringify(after.leaks));
  assert.ok(containsAscii(clean, "IHDR"));
  assert.ok(containsAscii(clean, "IDAT"));
  assert.ok(containsAscii(clean, "IEND"));
});

function webpChunk(type, data) {
  const pad = data.length % 2;
  const out = Buffer.alloc(8 + data.length + pad);
  out.write(type, 0, 4, "ascii");
  out.writeUInt32LE(data.length, 4);
  Buffer.from(data).copy(out, 8);
  return out;
}

test("WebP EXIF/XMP chunks are reported and stripped", async () => {
  const leakyJpeg = injectSampleMetadata(new Uint8Array(tinyJpg));
  // pull TIFF from injected exif: find Exif\0\0
  const buf = Buffer.from(leakyJpeg);
  const exifAt = buf.indexOf(Buffer.from("Exif\0\0", "latin1"));
  assert.ok(exifAt > 0);
  // APP1 length
  const segLen = buf.readUInt16BE(exifAt - 2);
  const tiff = buf.subarray(exifAt + 6, exifAt - 2 + segLen);
  const parsed = parseExifTiff(new Uint8Array(tiff));
  assert.ok(parsed.gps, "tiff gps");

  const base = Buffer.from(tinyWebp);
  const chunks = base.subarray(12);
  const vp8x = Buffer.alloc(10);
  vp8x[0] = 0x08 | 0x04; // EXIF + XMP flags
  // canvas size minus 1
  vp8x[4] = 63; vp8x[7] = 47;
  const body = Buffer.concat([
    webpChunk("VP8X", vp8x),
    chunks,
    webpChunk("EXIF", tiff),
    webpChunk("XMP ", Buffer.from("<x:xmpmeta>demo</x:xmpmeta>")),
  ]);
  const riff = Buffer.alloc(12 + body.length);
  riff.write("RIFF", 0);
  riff.writeUInt32LE(riff.length - 8, 4);
  riff.write("WEBP", 8);
  body.copy(riff, 12);
  const report = await inspectImage(new Uint8Array(riff));
  const joined = report.leaks.map((l) => l.label + " " + l.value).join("\n");
  assert.match(joined, /GPS location/);
  assert.match(joined, /XMP/);
  const clean = scrubImage(new Uint8Array(riff)).bytes;
  assert.equal(detectFormat(clean), "webp");
  assert.equal(containsAscii(clean, "EXIF"), false);
  assert.equal(containsAscii(clean, "XMP "), false);
  assert.equal(containsAscii(clean, "Pixel 7"), false);
  const after = await inspectImage(clean);
  assert.equal(after.leakCount, 0, JSON.stringify(after.leaks));
  // RIFF size matches
  const size = clean[4] | (clean[5] << 8) | (clean[6] << 16) | (clean[7] << 24);
  assert.equal(size, clean.length - 8);
});

test("stealth IMG_ filename format", () => {
  const name = stealthFilename("jpg", new Date(2026, 11, 25, 7, 5, 9));
  assert.equal(name, "IMG_20261225_070509.jpg");
  assert.equal(stealthFilename("png", new Date(2026, 0, 2, 3, 4, 5)), "IMG_20260102_030405.png");
  assert.equal(stealthFilename("webp", new Date(2026, 11, 25, 7, 5, 9)), "IMG_20261225_070509.webp");
  assert.doesNotMatch(name, /ghostscrub|youcognito/i);
});

test("USDC receipt evaluation and trial cookie", () => {
  process.env.SCRUB_PEPPER = "a".repeat(64);
  const receipt = {
    status: "0x1",
    blockNumber: "0x10",
    logs: [{
      address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x0000000000000000000000001111111111111111111111111111111111111111",
        "0x00000000000000000000000086a3d710c42f568fa165d39c3184f41c9d179470",
      ],
      data: "0x" + (1000000).toString(16),
    }],
  };
  const ok = evaluateUsdcReceipt(receipt);
  assert.equal(ok.authorized, true);
  const small = evaluateUsdcReceipt({ ...receipt, logs: [{ ...receipt.logs[0], data: "0x1" }] });
  assert.equal(small.authorized, false);
  const cookie = makeTrialCookieValue();
  assert.equal(isValidTrialUsed(cookie), true);
  assert.equal(isValidTrialUsed(cookie.slice(0, -2) + "zz"), false);
  assert.equal(YOUCOG_THRESHOLD, 10_000_000n * 10n ** 18n);
});

test("live YOUCOG holder balance check", async () => {
  const holder = await checkHolder("0x3067ab541253746AB353b842Fdc0970ffBDe13c7");
  assert.equal(holder.authorized, true, JSON.stringify(holder));
});

test("EXIF orientation tag 0x0112 is parsed", async () => {
  const bytes = new Uint8Array(fs.readFileSync(new URL("./fixtures/orient6.jpg", import.meta.url)));
  const report = await inspectImage(bytes);
  assert.equal(report.orientation, 6);
  const plain = await inspectImage(new Uint8Array(tinyJpg));
  assert.equal(plain.orientation, 1);
});
