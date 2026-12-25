// GhostScrub metadata inspector + lossless scrubber.
// Pure JavaScript, runs in the browser and in Node. No uploads.

const te = new TextDecoder("utf-8", { fatal: false });
const latin1 = new TextDecoder("latin1");

export function detectFormat(bytes) {
  const b = bytes;
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "jpeg";
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a) return "png";
  if (b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return "webp";
  return null;
}

export function stealthFilename(ext = "jpg", date = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  const e = ext === "jpeg" ? "jpg" : ext;
  return "IMG_" + date.getFullYear() + p(date.getMonth() + 1) + p(date.getDate()) + "_" + p(date.getHours()) + p(date.getMinutes()) + p(date.getSeconds()) + "." + e;
}

function ascii(bytes, start, len) {
  let s = "";
  const end = Math.min(bytes.length, start + len);
  for (let i = start; i < end; i++) {
    const c = bytes[i];
    if (c === 0) break;
    s += String.fromCharCode(c);
  }
  return s.trim();
}

function startsWithAscii(bytes, str, offset = 0) {
  if (bytes.length < offset + str.length) return false;
  for (let i = 0; i < str.length; i++) if (bytes[offset + i] !== str.charCodeAt(i)) return false;
  return true;
}

function previewText(s, n = 140) {
  const t = String(s || "").replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n) + "…" : t;
}

function leak(severity, label, value, extra = {}) {
  return { severity, label, value: value == null ? "" : String(value), ...extra };
}

// ---------------- TIFF / EXIF ----------------
const TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 };

function readTiff(buf) {
  if (buf.length < 8) return null;
  const le = buf[0] === 0x49 && buf[1] === 0x49;
  const be = buf[0] === 0x4d && buf[1] === 0x4d;
  if (!le && !be) return null;
  const u16 = (o) => le ? buf[o] | (buf[o + 1] << 8) : (buf[o] << 8) | buf[o + 1];
  const u32 = (o) => le
    ? (buf[o] | (buf[o + 1] << 8) | (buf[o + 2] << 16) | (buf[o + 3] << 24)) >>> 0
    : ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]) >>> 0;
  const i32 = (o) => le
    ? (buf[o] | (buf[o + 1] << 8) | (buf[o + 2] << 16) | (buf[o + 3] << 24))
    : ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]);
  if (u16(2) !== 42) return null;

  function readIfd(offset) {
    if (offset < 8 || offset + 2 > buf.length) return null;
    const count = u16(offset);
    if (count > 512) return null;
    const entries = [];
    let p = offset + 2;
    for (let i = 0; i < count; i++, p += 12) {
      if (p + 12 > buf.length) break;
      const tag = u16(p);
      const type = u16(p + 2);
      const cnt = u32(p + 4);
      const size = (TYPE_SIZE[type] || 1) * cnt;
      let dataOff = p + 8;
      if (size > 4) dataOff = u32(p + 8);
      entries.push({ tag, type, count: cnt, dataOff, size, valueField: p + 8 });
    }
    const next = p + 4 <= buf.length ? u32(p) : 0;
    return { entries, next };
  }

  function values(entry) {
    if (!entry) return null;
    const { type, count, dataOff } = entry;
    if (dataOff < 0 || dataOff >= buf.length) return null;
    if (type === 2 || type === 7 || type === 1 || type === 6) {
      if (type === 2) return ascii(buf, dataOff, count);
      return Array.from(buf.subarray(dataOff, Math.min(buf.length, dataOff + count)));
    }
    const out = [];
    const n = Math.min(count, 64);
    for (let i = 0; i < n; i++) {
      const o = dataOff + i * (TYPE_SIZE[type] || 1);
      if (o + (TYPE_SIZE[type] || 1) > buf.length) break;
      if (type === 3) out.push(u16(o));
      else if (type === 8) out.push(u16(o));
      else if (type === 4) out.push(u32(o));
      else if (type === 9) out.push(i32(o));
      else if (type === 5) {
        const num = u32(o), den = u32(o + 4);
        out.push(den ? num / den : 0);
      } else if (type === 10) {
        const num = i32(o), den = i32(o + 4);
        out.push(den ? num / den : 0);
      } else out.push(buf[o]);
    }
    return out;
  }

  const first = u32(4);
  return { readIfd, values, first, buf };
}

function findTag(ifd, tag) {
  return ifd && ifd.entries.find((e) => e.tag === tag);
}

function dmsToDecimal(dms, ref) {
  if (!dms || dms.length < 3) return null;
  let dec = Number(dms[0]) + Number(dms[1]) / 60 + Number(dms[2]) / 3600;
  const r = String(ref || "").toUpperCase();
  if (r === "S" || r === "W") dec = -dec;
  if (!Number.isFinite(dec)) return null;
  return dec;
}

function fmtCoord(n, pos, neg) {
  const hemi = n >= 0 ? pos : neg;
  return Math.abs(n).toFixed(6) + "° " + hemi;
}

export function parseExifTiff(tiffBytes) {
  const t = readTiff(tiffBytes);
  const findings = [];
  if (!t) return { findings, gps: null, thumbnail: false, orientation: 1 };
  const ifd0 = t.readIfd(t.first);
  if (!ifd0) return { findings, gps: null, thumbnail: false, orientation: 1 };

  const str = (ifd, tag) => {
    const e = findTag(ifd, tag);
    if (!e) return "";
    const v = t.values(e);
    return typeof v === "string" ? v : "";
  };

  const make = str(ifd0, 0x010f);
  const model = str(ifd0, 0x0110);
  const software = str(ifd0, 0x0131);
  const datetime = str(ifd0, 0x0132);
  const artist = str(ifd0, 0x013b);
  const copyright = str(ifd0, 0x8298);
  const serial0 = str(ifd0, 0xc62f); // CameraSerialNumber sometimes in IFD0

  if (make) findings.push(leak("medium", "Camera make", make));
  if (model) findings.push(leak("medium", "Camera / phone model", model));
  if (software) findings.push(leak("low", "Software", software));
  if (datetime) findings.push(leak("medium", "Date / time", datetime));
  if (artist) findings.push(leak("high", "Author / artist name", artist));
  if (copyright) findings.push(leak("low", "Copyright", copyright));

  const exifPtr = findTag(ifd0, 0x8769);
  let exifIfd = null;
  if (exifPtr) {
    const off = t.values(exifPtr);
    const o = Array.isArray(off) ? off[0] : off;
    exifIfd = t.readIfd(o);
  }
  if (exifIfd) {
    const dto = str(exifIfd, 0x9003);
    const dtd = str(exifIfd, 0x9004);
    const lens = str(exifIfd, 0xa434);
    const lensMake = str(exifIfd, 0xa433);
    const bodySerial = str(exifIfd, 0xa431);
    const lensSerial = str(exifIfd, 0xa435);
    const owner = str(exifIfd, 0xa430);
    const unique = str(exifIfd, 0xa420);
    if (dto) findings.push(leak("medium", "Date taken (original)", dto));
    else if (dtd) findings.push(leak("medium", "Date digitized", dtd));
    if (lensMake) findings.push(leak("medium", "Lens make", lensMake));
    if (lens) findings.push(leak("medium", "Lens model", lens));
    if (bodySerial || serial0) findings.push(leak("high", "Camera body serial number", bodySerial || serial0));
    if (lensSerial) findings.push(leak("high", "Lens serial number", lensSerial));
    if (owner) findings.push(leak("high", "Camera owner name", owner));
    if (unique) findings.push(leak("high", "Image unique ID", unique));
  }

  let gps = null;
  const gpsPtr = findTag(ifd0, 0x8825);
  if (gpsPtr) {
    const off = t.values(gpsPtr);
    const gpsIfd = t.readIfd(Array.isArray(off) ? off[0] : off);
    if (gpsIfd) {
      const latRef = str(gpsIfd, 0x0001);
      const lonRef = str(gpsIfd, 0x0003);
      const latV = t.values(findTag(gpsIfd, 0x0002));
      const lonV = t.values(findTag(gpsIfd, 0x0004));
      const lat = dmsToDecimal(latV, latRef);
      const lon = dmsToDecimal(lonV, lonRef);
      const altRefE = findTag(gpsIfd, 0x0005);
      const altV = t.values(findTag(gpsIfd, 0x0006));
      let alt = null;
      if (altV && altV.length) {
        alt = Number(altV[0]);
        const refBytes = altRefE ? t.values(altRefE) : null;
        const below = Array.isArray(refBytes) ? refBytes[0] === 1 : false;
        if (below) alt = -alt;
      }
      if (lat != null && lon != null) {
        gps = { lat, lon, alt };
        let value = fmtCoord(lat, "N", "S") + ", " + fmtCoord(lon, "E", "W");
        if (alt != null && Number.isFinite(alt)) value += " · altitude " + alt.toFixed(1) + " m";
        findings.push(leak("high", "GPS location", value, { badge: "HIGH RISK: Home/Location GPS Exposed", gps }));
      } else {
        findings.push(leak("high", "GPS metadata block", "GPS IFD present", { badge: "HIGH RISK: Home/Location GPS Exposed" }));
      }
    }
  }

  let thumbnail = false;
  if (ifd0.next && ifd0.next !== 0) {
    const ifd1 = t.readIfd(ifd0.next);
    if (ifd1) {
      const joff = findTag(ifd1, 0x0201);
      const jlen = findTag(ifd1, 0x0202);
      if (joff || jlen || ifd1.entries.length) thumbnail = true;
    }
  }
  if (thumbnail) findings.push(leak("medium", "Embedded EXIF thumbnail", "A smaller preview image is stored inside the metadata and can survive some edits."));

  let orientation = 1;
  const orientEntry = findTag(ifd0, 0x0112);
  if (orientEntry) {
    const ov = t.values(orientEntry);
    const n = Array.isArray(ov) ? Number(ov[0]) : Number(ov);
    if (n >= 1 && n <= 8) orientation = n;
  }
  if (orientation >= 2 && orientation <= 8) {
    findings.push(leak("low", "EXIF orientation", "Orientation " + orientation + " (photo is stored rotated or flipped and relies on this tag to display upright)"));
  }

  return { findings, gps, thumbnail, orientation };
}

function exifFromApp1(data) {
  if (startsWithAscii(data, "Exif\0\0")) return data.subarray(6);
  // some writers omit the second NUL
  if (startsWithAscii(data, "Exif")) return data.subarray(6);
  return null;
}

function scanXmp(text, findings, source) {
  const t = text || "";
  findings.push(leak("low", source + " XMP packet", previewText(t.replace(/<[^>]+>/g, " "), 120) || "XMP metadata present"));
  const gps = /GPSLatitude|exif:GPS|photoshop:City/i.test(t);
  if (gps) findings.push(leak("high", "GPS / location inside XMP", "Location fields found in the XMP packet", { badge: "HIGH RISK: Home/Location GPS Exposed" }));
  const creator = t.match(/dc:creator[\s\S]{0,200}/i);
  if (creator && /[A-Za-z]{2,}/.test(creator[0].replace(/<[^>]+>/g, ""))) {
    const name = previewText(creator[0].replace(/<[^>]+>/g, " "), 80);
    if (name) findings.push(leak("high", "Author name inside XMP", name));
  }
}

// ---------------- JPEG ----------------
function u16be(b, i) { return (b[i] << 8) | b[i + 1]; }

function jpegSegments(bytes) {
  const segs = [];
  let i = 2;
  const n = bytes.length;
  while (i < n) {
    if (bytes[i] !== 0xff) { i++; continue; }
    const markerStart = i;
    while (i < n && bytes[i] === 0xff) i++;
    if (i >= n) break;
    const marker = bytes[i++];
    if (marker === 0xd9) {
      segs.push({ marker, start: markerStart, end: i, kind: "eoi" });
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      segs.push({ marker, start: markerStart, end: i, kind: "standalone" });
      continue;
    }
    if (i + 2 > n) break;
    const len = u16be(bytes, i);
    if (len < 2 || i + len > n) break;
    const dataStart = i + 2;
    const dataEnd = i + len;
    if (marker === 0xda) {
      let j = dataEnd;
      while (j < n) {
        if (bytes[j] !== 0xff) { j++; continue; }
        let k = j + 1;
        while (k < n && bytes[k] === 0xff) k++;
        if (k >= n) { j = n; break; }
        const m = bytes[k];
        if (m === 0x00) { j = k + 1; continue; }
        if (m >= 0xd0 && m <= 0xd7) { j = k + 1; continue; }
        break;
      }
      segs.push({ marker, start: markerStart, end: j, dataStart, dataEnd, kind: "sos" });
      i = j;
      continue;
    }
    segs.push({ marker, start: markerStart, end: dataEnd, dataStart, dataEnd, kind: "seg", data: bytes.subarray(dataStart, dataEnd) });
    i = dataEnd;
  }
  return segs;
}

function parseIptc(data, findings) {
  // Photoshop IRB: "Photoshop 3.0\0" then 8BIM blocks
  let p = 0;
  if (startsWithAscii(data, "Photoshop 3.0")) {
    p = 14;
  }
  let foundIptc = false;
  while (p + 8 < data.length) {
    if (!(data[p] === 0x38 && data[p + 1] === 0x42 && data[p + 2] === 0x49 && data[p + 3] === 0x4d)) { p++; continue; }
    const id = (data[p + 4] << 8) | data[p + 5];
    let q = p + 6;
    const nameLen = data[q];
    q += 1 + nameLen;
    if ((nameLen + 1) % 2 === 1) q += 1;
    if (q + 4 > data.length) break;
    const size = ((data[q] << 24) | (data[q + 1] << 16) | (data[q + 2] << 8) | data[q + 3]) >>> 0;
    q += 4;
    const block = data.subarray(q, Math.min(data.length, q + size));
    if (id === 0x0404) {
      foundIptc = true;
      parseIptcDatasets(block, findings);
    }
    q += size;
    if (size % 2 === 1) q += 1;
    p = q;
  }
  if (!foundIptc) findings.push(leak("low", "Photoshop / IPTC block (APP13)", "Application metadata block present (" + data.length + " bytes)"));
}

function parseIptcDatasets(block, findings) {
  let p = 0;
  let any = false;
  while (p + 5 <= block.length) {
    if (block[p] !== 0x1c) { p++; continue; }
    const record = block[p + 1];
    const dataset = block[p + 2];
    const len = (block[p + 3] << 8) | block[p + 4];
    const val = latin1.decode(block.subarray(p + 5, Math.min(block.length, p + 5 + len))).trim();
    p += 5 + len;
    if (record !== 2 || !val) continue;
    any = true;
    if (dataset === 80) findings.push(leak("high", "IPTC author / by-line", val));
    else if (dataset === 110 || dataset === 101 || dataset === 90 || dataset === 92) findings.push(leak("high", "IPTC location", val, { badge: "HIGH RISK: Home/Location GPS Exposed" }));
    else if (dataset === 5) findings.push(leak("low", "IPTC title", val));
    else if (dataset === 120) findings.push(leak("low", "IPTC caption", previewText(val)));
    else if (dataset === 25) findings.push(leak("low", "IPTC keyword", val));
    else findings.push(leak("low", "IPTC field " + dataset, previewText(val)));
  }
  if (!any) findings.push(leak("low", "IPTC metadata (APP13)", "IPTC block present"));
}

function inspectJpeg(bytes) {
  const findings = [];
  const segs = jpegSegments(bytes);
  for (const s of segs) {
    if (s.kind !== "seg") continue;
    const m = s.marker;
    const data = s.data;
    if (m === 0xe1) {
      const tiff = exifFromApp1(data);
      if (tiff) {
        const parsed = parseExifTiff(tiff);
        findings.push(...parsed.findings);
        if (!parsed.findings.length) findings.push(leak("low", "EXIF block", "EXIF APP1 present (" + data.length + " bytes)"));
      } else if (startsWithAscii(data, "http://ns.adobe.com/xap/1.0/")) {
        const xml = te.decode(data.subarray(29));
        scanXmp(xml, findings, "JPEG");
      } else if (startsWithAscii(data, "http://ns.adobe.com/xmp/extension/")) {
        findings.push(leak("low", "Extended XMP", "Extended XMP packet present"));
      } else {
        findings.push(leak("low", "APP1 metadata", "APP1 segment present (" + data.length + " bytes)"));
      }
    } else if (m === 0xe2) {
      if (startsWithAscii(data, "ICC_PROFILE")) findings.push(leak("low", "ICC color profile", "Embedded ICC profile (" + data.length + " bytes)"));
      else if (startsWithAscii(data, "MPF")) findings.push(leak("medium", "Multi-picture format block", "MPF metadata present"));
      else findings.push(leak("low", "APP2 metadata", "APP2 segment present"));
    } else if (m === 0xed) {
      parseIptc(data, findings);
    } else if (m === 0xfe) {
      const c = latin1.decode(data).replace(/\0/g, "").trim();
      findings.push(leak("low", "JPEG comment", previewText(c) || "(empty comment)"));
    } else if (m >= 0xe0 && m <= 0xef && m !== 0xe0) {
      findings.push(leak("low", "APP" + (m - 0xe0) + " metadata", "Application segment present (" + data.length + " bytes)"));
    } else if (m === 0xe0 && !startsWithAscii(data, "JFIF") && !startsWithAscii(data, "JFXX")) {
      findings.push(leak("low", "APP0 metadata", "Non-JFIF APP0 segment present"));
    }
  }
  // trailing data after EOI
  const eoi = segs.find((s) => s.kind === "eoi");
  if (eoi && eoi.end < bytes.length) {
    findings.push(leak("low", "Data appended after image end", (bytes.length - eoi.end) + " trailing bytes"));
  }
  return findings;
}

function isStructuralJpeg(marker) {
  // Keep everything that is not an APPn or COM marker.
  if (marker >= 0xe0 && marker <= 0xef) return false;
  if (marker === 0xfe) return false;
  return true;
}

export function scrubJpeg(bytes) {
  const segs = jpegSegments(bytes);
  const parts = [bytes.subarray(0, 2)]; // SOI
  for (const s of segs) {
    if (s.kind === "eoi") {
      parts.push(bytes.subarray(s.start, s.end));
      break;
    }
    if (s.marker >= 0xe0 && s.marker <= 0xef) {
      if (s.marker === 0xe0 && s.data && (startsWithAscii(s.data, "JFIF") || startsWithAscii(s.data, "JFXX"))) {
        parts.push(bytes.subarray(s.start, s.end));
      }
      continue;
    }
    if (s.marker === 0xfe) continue;
    if (isStructuralJpeg(s.marker)) parts.push(bytes.subarray(s.start, s.end));
  }
  const hasEoi = segs.some((s) => s.kind === "eoi");
  if (!hasEoi) parts.push(new Uint8Array([0xff, 0xd9]));
  return concat(parts);
}

// ---------------- PNG ----------------
const PNG_KEEP = new Set(["IHDR", "PLTE", "tRNS", "IDAT", "IEND"]);

function pngChunks(bytes) {
  const chunks = [];
  let i = 8;
  while (i + 8 <= bytes.length) {
    const len = ((bytes[i] << 24) | (bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3]) >>> 0;
    const type = String.fromCharCode(bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]);
    const dataStart = i + 8;
    const dataEnd = dataStart + len;
    const end = dataEnd + 4;
    if (dataEnd > bytes.length || end > bytes.length) break;
    chunks.push({ type, start: i, end, data: bytes.subarray(dataStart, dataEnd), len });
    i = end;
    if (type === "IEND") break;
  }
  return chunks;
}

async function inflateZlib(data) {
  if (typeof DecompressionStream === "undefined") return null;
  try {
    const ds = new DecompressionStream("deflate");
    const stream = new Blob([data]).stream().pipeThrough(ds);
    const buf = await new Response(stream).arrayBuffer();
    return new Uint8Array(buf);
  } catch {
    return null;
  }
}

async function inspectPng(bytes) {
  const findings = [];
  const chunks = pngChunks(bytes);
  for (const c of chunks) {
    if (PNG_KEEP.has(c.type)) continue;
    // APNG animation chunks are image data, not metadata leaks
    if (c.type === "acTL" || c.type === "fcTL" || c.type === "fdAT") continue;
    if (c.type === "tEXt") {
      const z = c.data.indexOf(0);
      const key = latin1.decode(c.data.subarray(0, z < 0 ? c.data.length : z));
      const val = z < 0 ? "" : latin1.decode(c.data.subarray(z + 1));
      findings.push(leak(textSeverity(key, val), "PNG text: " + key, previewText(val)));
    } else if (c.type === "zTXt") {
      const z = c.data.indexOf(0);
      const key = latin1.decode(c.data.subarray(0, z < 0 ? c.data.length : z));
      let val = "";
      if (z >= 0 && z + 2 <= c.data.length) {
        const inflated = await inflateZlib(c.data.subarray(z + 2));
        if (inflated) val = latin1.decode(inflated);
      }
      findings.push(leak(textSeverity(key, val), "PNG compressed text: " + key, previewText(val) || "(compressed)"));
    } else if (c.type === "iTXt") {
      const z = c.data.indexOf(0);
      const key = te.decode(c.data.subarray(0, z < 0 ? c.data.length : z));
      let val = "";
      if (z >= 0) {
        const compFlag = c.data[z + 1];
        let p = z + 3;
        const langEnd = c.data.indexOf(0, p);
        p = langEnd < 0 ? p : langEnd + 1;
        const trEnd = c.data.indexOf(0, p);
        p = trEnd < 0 ? p : trEnd + 1;
        const rest = c.data.subarray(p);
        if (compFlag === 1) {
          const inflated = await inflateZlib(rest);
          val = inflated ? te.decode(inflated) : "";
        } else val = te.decode(rest);
      }
      findings.push(leak(textSeverity(key, val), "PNG international text: " + key, previewText(val)));
    } else if (c.type === "eXIf") {
      let tiff = c.data;
      if (startsWithAscii(tiff, "Exif")) tiff = tiff.subarray(6);
      const parsed = parseExifTiff(tiff);
      if (parsed.findings.length) findings.push(...parsed.findings);
      else findings.push(leak("medium", "PNG EXIF chunk", "eXIf chunk present (" + c.len + " bytes)"));
    } else if (c.type === "tIME") {
      if (c.data.length >= 7) {
        const y = (c.data[0] << 8) | c.data[1];
        const p = (n) => String(n).padStart(2, "0");
        findings.push(leak("medium", "PNG timestamp", y + "-" + p(c.data[2]) + "-" + p(c.data[3]) + " " + p(c.data[4]) + ":" + p(c.data[5]) + ":" + p(c.data[6])));
      } else findings.push(leak("medium", "PNG timestamp", "tIME chunk present"));
    } else if (c.type === "pHYs") {
      findings.push(leak("low", "PNG pixel density", "pHYs chunk present"));
    } else if (c.type === "iCCP") {
      const z = c.data.indexOf(0);
      const name = latin1.decode(c.data.subarray(0, z < 0 ? c.data.length : z));
      findings.push(leak("low", "ICC color profile", name || "iCCP chunk present"));
    } else if (c.type === "cHRM") {
      findings.push(leak("low", "PNG chromaticities", "cHRM chunk present"));
    } else if (c.type === "gAMA") {
      findings.push(leak("low", "PNG gamma", "gAMA chunk present"));
    } else {
      findings.push(leak("low", "PNG chunk " + c.type, c.len + " bytes"));
    }
  }
  const last = chunks[chunks.length - 1];
  if (last && last.type === "IEND" && last.end < bytes.length) {
    findings.push(leak("low", "Data appended after image end", (bytes.length - last.end) + " trailing bytes"));
  }
  return findings;
}

function textSeverity(key, val) {
  const k = (key + " " + val).toLowerCase();
  if (/gps|location|latitude|longitude/.test(k)) return "high";
  if (/author|artist|creator|owner|serial/.test(k)) return "high";
  if (/date|time|model|camera/.test(k)) return "medium";
  return "low";
}

export function scrubPng(bytes) {
  const chunks = pngChunks(bytes);
  const parts = [bytes.subarray(0, 8)];
  for (const c of chunks) {
    if (PNG_KEEP.has(c.type) || c.type === "acTL" || c.type === "fcTL" || c.type === "fdAT") {
      parts.push(bytes.subarray(c.start, c.end));
    }
  }
  return concat(parts);
}

// ---------------- WebP ----------------
function webpChunks(bytes) {
  const chunks = [];
  let i = 12;
  while (i + 8 <= bytes.length) {
    const type = String.fromCharCode(bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]);
    const size = (bytes[i + 4] | (bytes[i + 5] << 8) | (bytes[i + 6] << 16) | (bytes[i + 7] << 24)) >>> 0;
    const dataStart = i + 8;
    const dataEnd = dataStart + size;
    const padded = dataEnd + (size % 2);
    if (dataStart > bytes.length) break;
    chunks.push({ type, start: i, dataStart, dataEnd: Math.min(dataEnd, bytes.length), end: Math.min(padded, bytes.length), size, data: bytes.subarray(dataStart, Math.min(dataEnd, bytes.length)) });
    i = padded;
    if (padded <= i - 1) break;
  }
  return chunks;
}

function inspectWebp(bytes) {
  const findings = [];
  for (const c of webpChunks(bytes)) {
    const t = c.type;
    if (t === "EXIF") {
      let tiff = c.data;
      if (startsWithAscii(tiff, "Exif")) tiff = tiff.subarray(6);
      const parsed = parseExifTiff(tiff);
      if (parsed.findings.length) findings.push(...parsed.findings);
      else findings.push(leak("medium", "WebP EXIF chunk", "EXIF metadata present (" + c.size + " bytes)"));
    } else if (t === "XMP ") {
      scanXmp(te.decode(c.data), findings, "WebP");
    } else if (t === "ICCP") {
      findings.push(leak("low", "ICC color profile", "ICCP chunk present (" + c.size + " bytes)"));
    }
  }
  return findings;
}

export function scrubWebp(bytes) {
  const chunks = webpChunks(bytes);
  const kept = [];
  for (const c of chunks) {
    if (c.type === "EXIF" || c.type === "XMP " || c.type === "ICCP") continue;
    let raw = bytes.subarray(c.start, c.end);
    if (c.type === "VP8X" && c.data.length >= 1) {
      raw = raw.slice();
      // Clear ICC (0x20), EXIF (0x08), XMP (0x04) flags
      raw[8] = raw[8] & ~0x20 & ~0x08 & ~0x04;
    }
    kept.push(raw);
  }
  const body = concat(kept);
  const out = new Uint8Array(12 + body.length);
  out.set(bytes.subarray(0, 12), 0);
  out.set(body, 12);
  const riffSize = out.length - 8;
  out[4] = riffSize & 0xff;
  out[5] = (riffSize >>> 8) & 0xff;
  out[6] = (riffSize >>> 16) & 0xff;
  out[7] = (riffSize >>> 24) & 0xff;
  return out;
}

function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function orientationFromTiff(tiff) {
  const parsed = parseExifTiff(tiff);
  return parsed.orientation || 1;
}

export function readOrientation(bytes) {
  const format = detectFormat(bytes);
  if (format === "jpeg") {
    for (const s of jpegSegments(bytes)) {
      if (s.kind !== "seg" || s.marker !== 0xe1) continue;
      const tiff = exifFromApp1(s.data);
      if (tiff) return orientationFromTiff(tiff);
    }
    return 1;
  }
  if (format === "png") {
    for (const c of pngChunks(bytes)) {
      if (c.type !== "eXIf") continue;
      let tiff = c.data;
      if (startsWithAscii(tiff, "Exif")) tiff = tiff.subarray(6);
      return orientationFromTiff(tiff);
    }
    return 1;
  }
  if (format === "webp") {
    for (const c of webpChunks(bytes)) {
      if (c.type !== "EXIF") continue;
      let tiff = c.data;
      if (startsWithAscii(tiff, "Exif")) tiff = tiff.subarray(6);
      return orientationFromTiff(tiff);
    }
  }
  return 1;
}

export function jpegPixelSize(bytes) {
  if (detectFormat(bytes) !== "jpeg") return null;
  for (const s of jpegSegments(bytes)) {
    if (s.kind !== "seg" || !s.data) continue;
    const m = s.marker;
    const sof = (m >= 0xc0 && m <= 0xc3) || (m >= 0xc5 && m <= 0xc7) || (m >= 0xc9 && m <= 0xcb) || (m >= 0xcd && m <= 0xcf);
    if (!sof || s.data.length < 5) continue;
    const height = (s.data[1] << 8) | s.data[2];
    const width = (s.data[3] << 8) | s.data[4];
    return { width, height };
  }
  return null;
}

export async function inspectImage(bytes) {
  const format = detectFormat(bytes);
  if (!format) return { format: null, leaks: [], leakCount: 0, orientation: 1, error: "Unsupported file. Use a JPG, PNG, or WebP photo." };
  let leaks = [];
  if (format === "jpeg") leaks = inspectJpeg(bytes);
  else if (format === "png") leaks = await inspectPng(bytes);
  else leaks = inspectWebp(bytes);
  const orientation = readOrientation(bytes);
  return { format, leaks, leakCount: leaks.length, orientation };
}

export function scrubImage(bytes) {
  const format = detectFormat(bytes);
  if (format === "jpeg") return { format, bytes: scrubJpeg(bytes) };
  if (format === "png") return { format, bytes: scrubPng(bytes) };
  if (format === "webp") return { format, bytes: scrubWebp(bytes) };
  throw new Error("Unsupported file. Use a JPG, PNG, or WebP photo.");
}

export function extensionFor(format) {
  if (format === "png") return "png";
  if (format === "webp") return "webp";
  return "jpg";
}

export function mimeFor(format) {
  if (format === "png") return "image/png";
  if (format === "webp") return "image/webp";
  return "image/jpeg";
}

// ---------------- Sample leaky JPEG metadata injection ----------------
function u16le(n) { return [n & 0xff, (n >> 8) & 0xff]; }
function u32le(n) { return [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]; }

function asciiZ(s) {
  const a = [];
  for (let i = 0; i < s.length; i++) a.push(s.charCodeAt(i));
  a.push(0);
  return a;
}

function buildSampleExif(thumbJpeg) {
  // Little-endian TIFF with IFD0, Exif IFD, GPS IFD, and IFD1 thumbnail.
  const make = asciiZ("Google");
  const model = asciiZ("Pixel 7");
  const software = asciiZ("Android HDR+");
  const datetime = asciiZ("2026:12:24 18:42:11");
  const artist = asciiZ("Sample Photographer");
  const dto = asciiZ("2026:12:24 18:42:11");
  const lens = asciiZ("Pixel 7 rear camera 6.81mm f/1.85");
  const serial = asciiZ("PX7-DEMO-00421");

  const ifd0Count = 7;
  const ifd0Off = 8;
  const ifd0Size = 2 + ifd0Count * 12 + 4;
  let cursor = ifd0Off + ifd0Size;

  const makeOff = cursor; cursor += make.length;
  const modelOff = cursor; cursor += model.length;
  const softOff = cursor; cursor += software.length;
  const dtOff = cursor; cursor += datetime.length;
  const artistOff = cursor; cursor += artist.length;

  const exifCount = 3;
  const exifOff = cursor;
  const exifSize = 2 + exifCount * 12 + 4;
  cursor += exifSize;
  const dtoOff = cursor; cursor += dto.length;
  const lensOff = cursor; cursor += lens.length;
  const serialOff = cursor; cursor += serial.length;

  const gpsCount = 6;
  const gpsOff = cursor;
  const gpsSize = 2 + gpsCount * 12 + 4;
  cursor += gpsSize;
  const latOff = cursor; cursor += 24;
  const lonOff = cursor; cursor += 24;
  const altOff = cursor; cursor += 8;

  const ifd1Count = 3;
  const ifd1Off = cursor;
  const ifd1Size = 2 + ifd1Count * 12 + 4;
  cursor += ifd1Size;
  const thumbOff = cursor;

  const buf = [];
  const put = (arr) => { for (const b of arr) buf.push(b); };
  const entry = (tag, type, count, valueBytes) => {
    put(u16le(tag)); put(u16le(type)); put(u32le(count));
    const v = valueBytes.slice();
    while (v.length < 4) v.push(0);
    put(v.slice(0, 4));
  };
  const rational = (num, den) => { put(u32le(num)); put(u32le(den)); };

  put([0x49, 0x49, 42, 0]);
  put(u32le(ifd0Off));

  put(u16le(ifd0Count));
  entry(0x010f, 2, make.length, u32le(makeOff));
  entry(0x0110, 2, model.length, u32le(modelOff));
  entry(0x0131, 2, software.length, u32le(softOff));
  entry(0x0132, 2, datetime.length, u32le(dtOff));
  entry(0x013b, 2, artist.length, u32le(artistOff));
  entry(0x8769, 4, 1, u32le(exifOff));
  entry(0x8825, 4, 1, u32le(gpsOff));
  put(u32le(ifd1Off));

  put(make); put(model); put(software); put(datetime); put(artist);

  put(u16le(exifCount));
  entry(0x9003, 2, dto.length, u32le(dtoOff));
  entry(0xa431, 2, serial.length, u32le(serialOff));
  entry(0xa434, 2, lens.length, u32le(lensOff));
  put(u32le(0));
  put(dto); put(lens); put(serial);

  // San Francisco demo coordinates: 37°46'29.64" N, 122°25'9.84" W
  put(u16le(gpsCount));
  entry(0x0001, 2, 2, [0x4e, 0x00]); // N
  entry(0x0002, 5, 3, u32le(latOff));
  entry(0x0003, 2, 2, [0x57, 0x00]); // W
  entry(0x0004, 5, 3, u32le(lonOff));
  entry(0x0005, 1, 1, [0x00]);
  entry(0x0006, 5, 1, u32le(altOff));
  put(u32le(0));
  rational(37, 1); rational(46, 1); rational(2964, 100);
  rational(122, 1); rational(25, 1); rational(984, 100);
  rational(16, 1);

  const thumb = thumbJpeg && thumbJpeg.length ? thumbJpeg : new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
  put(u16le(ifd1Count));
  entry(0x0103, 3, 1, u16le(6));
  entry(0x0201, 4, 1, u32le(thumbOff));
  entry(0x0202, 4, 1, u32le(thumb.length));
  put(u32le(0));
  for (let i = 0; i < thumb.length; i++) buf.push(thumb[i]);

  return new Uint8Array(buf);
}

function appSegment(marker, payload) {
  const len = payload.length + 2;
  const out = new Uint8Array(2 + 2 + payload.length);
  out[0] = 0xff; out[1] = marker;
  out[2] = (len >> 8) & 0xff; out[3] = len & 0xff;
  out.set(payload, 4);
  return out;
}

function strBytes(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

export function injectSampleMetadata(jpegBytes) {
  if (detectFormat(jpegBytes) !== "jpeg") throw new Error("Sample source must be a JPEG.");
  const exifPayload = concat([strBytes("Exif\0\0"), buildSampleExif(jpegBytes)]);
  const xmp = strBytes('http://ns.adobe.com/xap/1.0/\0<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" dc:creator="Sample Photographer"/></rdf:RDF></x:xmpmeta><?xpacket end="w"?>');
  const comment = strBytes("Demo photo comment: taken near home");
  // Insert after SOI, before existing segments.
  return concat([
    jpegBytes.subarray(0, 2),
    appSegment(0xe1, exifPayload),
    appSegment(0xe1, xmp),
    appSegment(0xfe, comment),
    jpegBytes.subarray(2),
  ]);
}

export function formatBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}
