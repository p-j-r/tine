"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ============================================================================
// TinePath
// ============================================================================

function globToRegex(pattern) {
  let out = "^";
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        if (pattern[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else if (ch === "{") {
      const close = pattern.indexOf("}", i + 1);
      if (close !== -1) {
        const inner = pattern.slice(i + 1, close);
        const parts = inner.split(",").map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
        out += "(?:" + parts.join("|") + ")";
        i = close + 1;
      } else {
        out += "\\{";
        i += 1;
      }
    } else if (ch === "[") {
      const close = pattern.indexOf("]", i + 1);
      if (close !== -1) {
        let body = pattern.slice(i + 1, close);
        if (body.startsWith("!")) {
          body = "^" + body.slice(1);
        }
        out += "[" + body + "]";
        i = close + 1;
      } else {
        out += "\\[";
        i += 1;
      }
    } else if ("\\^$.|+()".includes(ch)) {
      out += "\\" + ch;
      i += 1;
    } else {
      out += ch;
      i += 1;
    }
  }
  out += "$";
  return new RegExp(out);
}

const TinePath = {
  normalize(p) {
    const s = String(p);
    if (s.includes("\0")) {
      throw new Error("InvalidInput: path contains NUL byte");
    }
    const replaced = s.replace(/\\/g, "/");
    if (replaced.startsWith("/")) {
      throw new Error(
        "PermissionDenied: absolute paths are forbidden; paths must be relative to the capability root"
      );
    }
    const parts = [];
    for (const seg of replaced.split("/")) {
      if (seg === "" || seg === ".") {
        continue;
      }
      if (seg === "..") {
        if (parts.length === 0) {
          throw new Error(`PermissionDenied: path escapes capability root: ${s}`);
        }
        parts.pop();
      } else {
        parts.push(seg);
      }
    }
    return parts.length === 0 ? "." : parts.join("/");
  },

  join(base, child) {
    const b = TinePath.normalize(base);
    if (b === ".") {
      return TinePath.normalize(child);
    }
    return TinePath.normalize(`${b}/${child}`);
  },

  parent(p) {
    const trimmed = String(p).replace(/\/+$/, "");
    const idx = trimmed.lastIndexOf("/");
    if (idx === -1) {
      return null;
    }
    return trimmed.slice(0, idx);
  },

  file_name(p) {
    const trimmed = String(p).replace(/\/+$/, "");
    if (trimmed === "" || trimmed === ".") {
      return null;
    }
    const idx = trimmed.lastIndexOf("/");
    return idx === -1 ? trimmed : trimmed.slice(idx + 1);
  },

  extension(p) {
    const name = TinePath.file_name(p);
    if (name === null) {
      return null;
    }
    const idx = name.lastIndexOf(".");
    if (idx <= 0) {
      return null;
    }
    return name.slice(idx + 1);
  },

  file_stem(p) {
    const name = TinePath.file_name(p);
    if (name === null) {
      return null;
    }
    const idx = name.lastIndexOf(".");
    if (idx > 0) {
      return name.slice(0, idx);
    }
    return name;
  },

  glob_match(pattern, p) {
    const rx = globToRegex(String(pattern));
    return rx.test(String(p));
  },
};

// ============================================================================
// TineJson
// ============================================================================

function canonicalizeJson(val) {
  if (val === null || val === undefined) {
    return null;
  }
  if (typeof val === "bigint") {
    return Number(val);
  }
  if (Array.isArray(val)) {
    return val.map((item) => canonicalizeJson(item));
  }
  if (typeof val === "object") {
    const out = {};
    const keys = Object.keys(val).sort(cmpStr);
    for (const k of keys) {
      if (val[k] !== undefined) {
        out[k] = canonicalizeJson(val[k]);
      }
    }
    return out;
  }
  return val;
}

const TineJson = {
  parse(s) {
    return JSON.parse(String(s));
  },
  to_string(v) {
    return JSON.stringify(canonicalizeJson(v));
  },
  to_string_pretty(v) {
    return JSON.stringify(canonicalizeJson(v), null, 2);
  },
};

// ============================================================================
// TineCsv
// ============================================================================

const TineCsv = {
  parse(input) {
    const s = String(input);
    if (s.length === 0) {
      return [];
    }
    const rows = [];
    let row = [];
    let field = "";
    let inQuotes = false;
    let atFieldStart = true;

    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < s.length && s[i + 1] === '"') {
            field += '"';
            i += 1;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
      } else if (atFieldStart && ch === '"') {
        inQuotes = true;
        atFieldStart = false;
      } else if (ch === ",") {
        row.push(field);
        field = "";
        atFieldStart = true;
      } else if (ch === "\r") {
        if (i + 1 < s.length && s[i + 1] === "\n") {
          i += 1;
        }
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
        atFieldStart = true;
      } else if (ch === "\n") {
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
        atFieldStart = true;
      } else {
        field += ch;
        atFieldStart = false;
      }
    }

    if (!atFieldStart || row.length > 0 || field.length > 0) {
      row.push(field);
      rows.push(row);
    }
    return rows;
  },

  parse_with_headers(input) {
    const rows = TineCsv.parse(input);
    if (rows.length === 0) {
      return [];
    }
    const headers = rows[0];
    const out = [];
    for (let r = 1; r < rows.length; r++) {
      const row = rows[r];
      const obj = {};
      for (let c = 0; c < headers.length; c++) {
        obj[headers[c]] = c < row.length ? row[c] : "";
      }
      out.push(obj);
    }
    return out;
  },

  to_csv(rows) {
    if (!rows || rows.length === 0) {
      return "";
    }
    let out = "";
    for (const row of rows) {
      const encoded = [];
      for (const raw of row) {
        const cell = String(raw);
        if (
          cell.includes(",") ||
          cell.includes('"') ||
          cell.includes("\n") ||
          cell.includes("\r")
        ) {
          encoded.push('"' + cell.replace(/"/g, '""') + '"');
        } else {
          encoded.push(cell);
        }
      }
      out += encoded.join(",") + "\n";
    }
    return out;
  },
};

// ============================================================================
// TineRegex
// ============================================================================

function compileJsRegex(pattern, extraFlags) {
  let pat = String(pattern);
  let flags = extraFlags || "";
  const m = pat.match(/^\(\?([ims]+)\)/);
  if (m) {
    for (const f of m[1]) {
      if (!flags.includes(f)) {
        flags += f;
      }
    }
    pat = pat.slice(m[0].length);
  }
  return new RegExp(pat, flags);
}

function makeCaptures(m) {
  const groups = [];
  let searchFrom = m.index;
  for (let i = 0; i < m.length; i++) {
    const val = m[i];
    if (val === undefined) {
      groups.push(null);
    } else if (i === 0) {
      groups.push({ start: m.index, end: m.index + val.length, text: val });
    } else {
      const pos = m[0].indexOf(val, searchFrom - m.index);
      const start = pos >= 0 ? m.index + pos : m.index;
      if (pos >= 0) {
        searchFrom = start;
      }
      groups.push({ start, end: start + val.length, text: val });
    }
  }
  return {
    len() {
      return groups.length;
    },
    is_empty() {
      return groups.length === 0;
    },
    get(index) {
      return index >= 0 && index < groups.length ? groups[index] : null;
    },
    as_str(index) {
      const g = this.get(index);
      return g ? g.text : null;
    },
  };
}

class TineRegex {
  constructor(pattern) {
    this._pattern = String(pattern);
    this._re = compileJsRegex(this._pattern, "");
    this._reGlobal = compileJsRegex(this._pattern, "g");
  }

  static new(pattern) {
    return new TineRegex(pattern);
  }

  as_str() {
    return this._pattern;
  }

  is_match(text) {
    this._re.lastIndex = 0;
    return this._re.test(String(text));
  }

  find(text) {
    const s = String(text);
    this._re.lastIndex = 0;
    const m = this._re.exec(s);
    if (!m) return null;
    return { start: m.index, end: m.index + m[0].length, text: m[0] };
  }

  find_all(text) {
    const s = String(text);
    const rx = new RegExp(this._reGlobal.source, this._reGlobal.flags);
    const out = [];
    let m;
    while ((m = rx.exec(s)) !== null) {
      out.push({ start: m.index, end: m.index + m[0].length, text: m[0] });
      if (m[0].length === 0) {
        rx.lastIndex += 1;
      }
    }
    return out;
  }

  captures(text) {
    const s = String(text);
    this._re.lastIndex = 0;
    const m = this._re.exec(s);
    return m ? makeCaptures(m) : null;
  }

  captures_all(text) {
    const s = String(text);
    const rx = new RegExp(this._reGlobal.source, this._reGlobal.flags);
    const out = [];
    let m;
    while ((m = rx.exec(s)) !== null) {
      out.push(makeCaptures(m));
      if (m[0].length === 0) {
        rx.lastIndex += 1;
      }
    }
    return out;
  }

  replace(text, rep) {
    return String(text).replace(this._re, String(rep));
  }

  replace_all(text, rep) {
    const rx = new RegExp(this._reGlobal.source, this._reGlobal.flags);
    return String(text).replace(rx, String(rep));
  }

  split(text) {
    const s = String(text);
    const rx = new RegExp(this._reGlobal.source, this._reGlobal.flags);
    const out = [];
    let last = 0;
    let m;
    while ((m = rx.exec(s)) !== null) {
      out.push(s.slice(last, m.index));
      last = m.index + m[0].length;
      if (m[0].length === 0) {
        rx.lastIndex += 1;
      }
    }
    out.push(s.slice(last));
    return out;
  }
}

// ============================================================================
// TineDiff
// ============================================================================

function splitLinesKeepEnds(s) {
  if (!s) return [];
  const out = [];
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) === 10) {
      out.push(s.slice(start, i + 1));
      start = i + 1;
    }
  }
  if (start < s.length) {
    out.push(s.slice(start));
  }
  return out;
}

function myersDiffLines(oldLines, newLines) {
  const n = oldLines.length;
  const m = newLines.length;
  if (n === 0 && m === 0) return [];
  if (n === 0) return newLines.map((value) => ({ tag: "Insert", value }));
  if (m === 0) return oldLines.map((value) => ({ tag: "Delete", value }));

  const max = n + m;
  const offset = max;
  const v = new Int32Array(2 * max + 1);
  const trace = [];

  let foundD = max;
  for (let d = 0; d <= max; d++) {
    trace.push(v.slice());
    let done = false;
    for (let k = -d; k <= d; k += 2) {
      let x;
      if (k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1])) {
        x = v[offset + k + 1];
      } else {
        x = v[offset + k - 1] + 1;
      }
      let y = x - k;
      while (x < n && y < m && oldLines[x] === newLines[y]) {
        x += 1;
        y += 1;
      }
      v[offset + k] = x;
      if (x >= n && y >= m) {
        foundD = d;
        done = true;
        break;
      }
    }
    if (done) break;
  }

  const revChanges = [];
  let x = n;
  let y = m;
  for (let d = foundD; d > 0; d--) {
    const vPrev = trace[d];
    const k = x - y;
    let prevK;
    if (k === -d || (k !== d && vPrev[offset + k - 1] < vPrev[offset + k + 1])) {
      prevK = k + 1;
    } else {
      prevK = k - 1;
    }
    const prevX = vPrev[offset + prevK];
    const prevY = prevX - prevK;

    while (x > prevX && y > prevY) {
      x -= 1;
      y -= 1;
      revChanges.push({ tag: "Equal", value: oldLines[x] });
    }

    if (x === prevX) {
      y -= 1;
      revChanges.push({ tag: "Insert", value: newLines[y] });
    } else {
      x -= 1;
      revChanges.push({ tag: "Delete", value: oldLines[x] });
    }
  }

  while (x > 0 && y > 0) {
    x -= 1;
    y -= 1;
    revChanges.push({ tag: "Equal", value: oldLines[x] });
  }

  revChanges.reverse();
  return revChanges;
}

function formatHunkRange(start0, len) {
  if (len === 1) {
    return `${start0 + 1}`;
  }
  if (len === 0) {
    return `${start0},0`;
  }
  return `${start0 + 1},${len}`;
}

function splitRustLines(s) {
  if (s === "") return [];
  let trimmed = s;
  if (trimmed.endsWith("\r\n")) {
    trimmed = trimmed.slice(0, -2);
  } else if (trimmed.endsWith("\n")) {
    trimmed = trimmed.slice(0, -1);
  }
  return trimmed.split(/\r?\n/);
}

function parseHunkOldStart(header) {
  if (!header.startsWith("@@ -")) {
    throw new Error(`Patch: invalid hunk header: ${header}`);
  }
  const rest = header.slice(4);
  const oldPart = rest.split(/\s+/)[0];
  if (!oldPart) {
    throw new Error(`Patch: invalid hunk header: ${header}`);
  }
  const startStr = oldPart.split(",")[0];
  const n = Number(startStr);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Patch: invalid hunk start in header: ${header}`);
  }
  return n;
}

const TineDiff = {
  diff_lines(oldText, newText) {
    const oldLines = splitLinesKeepEnds(String(oldText));
    const newLines = splitLinesKeepEnds(String(newText));
    return myersDiffLines(oldLines, newLines);
  },

  unified_diff(oldText, newText, oldName, newName) {
    const oldLines = splitLinesKeepEnds(String(oldText));
    const newLines = splitLinesKeepEnds(String(newText));
    const changes = myersDiffLines(oldLines, newLines);

    // Build indexed entries for grouping into hunks with context radius = 3.
    const items = [];
    let oi = 0;
    let ni = 0;
    for (const c of changes) {
      items.push({ tag: c.tag, value: c.value, oldIdx: oi, newIdx: ni });
      if (c.tag === "Equal") {
        oi += 1;
        ni += 1;
      } else if (c.tag === "Delete") {
        oi += 1;
      } else {
        ni += 1;
      }
    }

    const changeIndices = [];
    for (let i = 0; i < items.length; i++) {
      if (items[i].tag !== "Equal") {
        changeIndices.push(i);
      }
    }
    if (changeIndices.length === 0) {
      return "";
    }

    const radius = 3;
    const groups = [];
    let gStart = Math.max(0, changeIndices[0] - radius);
    let gEnd = Math.min(items.length, changeIndices[0] + radius + 1);

    for (let k = 1; k < changeIndices.length; k++) {
      const idx = changeIndices[k];
      const nextStart = Math.max(0, idx - radius);
      const nextEnd = Math.min(items.length, idx + radius + 1);
      if (nextStart <= gEnd) {
        gEnd = Math.max(gEnd, nextEnd);
      } else {
        groups.push([gStart, gEnd]);
        gStart = nextStart;
        gEnd = nextEnd;
      }
    }
    groups.push([gStart, gEnd]);

    let out = `--- ${oldName}\n+++ ${newName}\n`;
    for (const [s, e] of groups) {
      const slice = items.slice(s, e);
      const oldStart = slice[0].oldIdx;
      const newStart = slice[0].newIdx;
      let oldLen = 0;
      let newLen = 0;
      for (const it of slice) {
        if (it.tag === "Equal") {
          oldLen += 1;
          newLen += 1;
        } else if (it.tag === "Delete") {
          oldLen += 1;
        } else {
          newLen += 1;
        }
      }
      out += `@@ -${formatHunkRange(oldStart, oldLen)} +${formatHunkRange(newStart, newLen)} @@\n`;
      for (const it of slice) {
        const prefix = it.tag === "Equal" ? " " : it.tag === "Delete" ? "-" : "+";
        out += prefix + it.value;
        if (!it.value.endsWith("\n")) {
          out += "\n\\ No newline at end of file\n";
        }
      }
    }
    return out;
  },

  apply_patch(base, patch) {
    const baseStr = String(base);
    const patchStr = String(patch);
    const baseLines = splitRustLines(baseStr);
    const trailingNewline = baseStr.endsWith("\n");
    const patchLines = splitRustLines(patchStr);
    let i = 0;
    let offset = 0;
    let appliedHunk = false;

    while (i < patchLines.length) {
      const line = patchLines[i];
      if (line.startsWith("--- ") || line.startsWith("+++ ") || line.startsWith("diff ")) {
        i += 1;
        continue;
      }
      if (!line.startsWith("@@")) {
        i += 1;
        continue;
      }
      appliedHunk = true;
      const oldStart = parseHunkOldStart(line);
      let cursor = Math.max(0, Math.max(0, oldStart - 1) + offset);
      i += 1;

      while (i < patchLines.length && !patchLines[i].startsWith("@@")) {
        const hline = patchLines[i];
        if (hline === "\\ No newline at end of file") {
          i += 1;
          continue;
        }
        if (hline.startsWith(" ")) {
          const rest = hline.slice(1);
          if (baseLines[cursor] !== rest) {
            throw new Error(
              `Patch: context mismatch at line ${cursor + 1}: expected ${JSON.stringify(rest)}`
            );
          }
          cursor += 1;
        } else if (hline.startsWith("-")) {
          const rest = hline.slice(1);
          if (baseLines[cursor] !== rest) {
            throw new Error(
              `Patch: delete mismatch at line ${cursor + 1}: expected ${JSON.stringify(rest)}`
            );
          }
          baseLines.splice(cursor, 1);
          offset -= 1;
        } else if (hline.startsWith("+")) {
          const rest = hline.slice(1);
          if (cursor > baseLines.length) {
            throw new Error("Patch: insert past end of file");
          }
          baseLines.splice(cursor, 0, rest);
          cursor += 1;
          offset += 1;
        } else {
          throw new Error(`Patch: unexpected patch line: ${hline}`);
        }
        i += 1;
      }
    }

    if (!appliedHunk && patchStr.trim().length > 0) {
      throw new Error("Patch: no valid @@ hunks found in patch");
    }

    let out = baseLines.join("\n");
    if ((trailingNewline || baseLines.length > 0) && (baseStr.length > 0 || out.length > 0)) {
      out += "\n";
    }
    return out;
  },
};

// ============================================================================
// TineHash (SHA-256 via Node crypto + pure-JS BLAKE3)
// ============================================================================

const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const BLAKE3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function blake3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 7);
}

function blake3Compress(cv, block64, counter, blockLen, flags) {
  let m = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    const off = i * 4;
    m[i] =
      (block64[off] |
        (block64[off + 1] << 8) |
        (block64[off + 2] << 16) |
        (block64[off + 3] << 24)) >>>
      0;
  }
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) s[i] = cv[i];
  s[8] = BLAKE3_IV[0];
  s[9] = BLAKE3_IV[1];
  s[10] = BLAKE3_IV[2];
  s[11] = BLAKE3_IV[3];
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  for (let round = 0; round < 7; round++) {
    blake3G(s, 0, 4, 8, 12, m[0], m[1]);
    blake3G(s, 1, 5, 9, 13, m[2], m[3]);
    blake3G(s, 2, 6, 10, 14, m[4], m[5]);
    blake3G(s, 3, 7, 11, 15, m[6], m[7]);
    blake3G(s, 0, 5, 10, 15, m[8], m[9]);
    blake3G(s, 1, 6, 11, 12, m[10], m[11]);
    blake3G(s, 2, 7, 8, 13, m[12], m[13]);
    blake3G(s, 3, 4, 9, 14, m[14], m[15]);
    if (round < 6) {
      const nextM = new Uint32Array(16);
      for (let i = 0; i < 16; i++) {
        nextM[i] = m[BLAKE3_PERM[i]];
      }
      m = nextM;
    }
  }

  for (let i = 0; i < 8; i++) {
    s[i] = (s[i] ^ s[i + 8]) >>> 0;
    s[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
  }
  return s;
}

function blake3ParentCv(left, right, flags) {
  const blk = new Uint8Array(64);
  for (let i = 0; i < 8; i++) {
    const lv = left[i];
    blk[i * 4] = lv & 0xff;
    blk[i * 4 + 1] = (lv >>> 8) & 0xff;
    blk[i * 4 + 2] = (lv >>> 16) & 0xff;
    blk[i * 4 + 3] = (lv >>> 24) & 0xff;
    const rv = right[i];
    blk[32 + i * 4] = rv & 0xff;
    blk[32 + i * 4 + 1] = (rv >>> 8) & 0xff;
    blk[32 + i * 4 + 2] = (rv >>> 16) & 0xff;
    blk[32 + i * 4 + 3] = (rv >>> 24) & 0xff;
  }
  return blake3Compress(BLAKE3_IV, blk, 0, 64, PARENT | flags).subarray(0, 8);
}

function blake3WordsToHex(cv) {
  let hex = "";
  for (let i = 0; i < 8; i++) {
    const w = cv[i];
    for (let b = 0; b < 4; b++) {
      hex += ((w >>> (b * 8)) & 0xff).toString(16).padStart(2, "0");
    }
  }
  return hex;
}

function blake3HashBytes(data) {
  const bytes = data instanceof Uint8Array ? data : Buffer.from(data);
  const nChunks = Math.max(1, Math.ceil(bytes.length / 1024));
  const stack = [];

  for (let c = 0; c < nChunks; c++) {
    const chunkStart = c * 1024;
    const chunkEnd = Math.min(bytes.length, chunkStart + 1024);
    const chunkLen = chunkEnd - chunkStart;
    let cv = new Uint32Array(BLAKE3_IV);
    const nb = Math.max(1, Math.ceil(chunkLen / 64));

    for (let b = 0; b < nb; b++) {
      const segStart = chunkStart + b * 64;
      const segEnd = Math.min(chunkEnd, segStart + 64);
      const segLen = segEnd - segStart;
      const blk = new Uint8Array(64);
      blk.set(bytes.subarray(segStart, segEnd), 0);
      let flags = 0;
      if (b === 0) flags |= CHUNK_START;
      if (b === nb - 1) flags |= CHUNK_END;
      if (nChunks === 1 && b === nb - 1) flags |= ROOT;
      cv = blake3Compress(cv, blk, c, segLen, flags).subarray(0, 8);
    }

    if (nChunks === 1) {
      return blake3WordsToHex(cv);
    }

    let totalChunks = c + 1;
    while ((totalChunks & 1) === 0) {
      if (c === nChunks - 1 && stack.length === 1) {
        cv = blake3ParentCv(stack.pop(), cv, ROOT);
        return blake3WordsToHex(cv);
      }
      cv = blake3ParentCv(stack.pop(), cv, 0);
      totalChunks >>>= 1;
    }
    stack.push(cv);
  }

  while (stack.length > 1) {
    const right = stack.pop();
    const left = stack.pop();
    const flags = stack.length === 0 ? ROOT : 0;
    stack.push(blake3ParentCv(left, right, flags));
  }
  return blake3WordsToHex(stack[0]);
}

const TineHash = {
  sha256(bytes) {
    return crypto.createHash("sha256").update(Buffer.from(bytes)).digest("hex");
  },
  sha256_str(s) {
    return crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
  },
  blake3(bytes) {
    return blake3HashBytes(bytes);
  },
  blake3_str(s) {
    return blake3HashBytes(Buffer.from(String(s), "utf8"));
  },
};

// ============================================================================
// Runtime & Capabilities (cx, Task, join_all, join_any)
// ============================================================================

class Task {
  constructor(prompt) {
    this.prompt = String(prompt);
    this._budget_microusd = null;
    this._grants = [];
    this._profile = null;
  }
  static new(prompt) {
    return new Task(prompt);
  }
  budget_microusd(n) {
    this._budget_microusd = Number(n);
    return this;
  }
  grant(g) {
    this._grants.push(g);
    return this;
  }
  profile(p) {
    this._profile = String(p);
    return this;
  }
}

class Report {
  constructor(raw) {
    this._raw = raw;
  }
  found() {
    return Boolean(this._raw.found);
  }
  summary() {
    return String(this._raw.summary ?? "");
  }
  text() {
    return String(this._raw.text ?? "");
  }
  status() {
    return String(this._raw.status ?? "ok");
  }
  ok() {
    return this._raw.ok !== undefined ? Boolean(this._raw.ok) : true;
  }
  data() {
    return this._raw.data === undefined ? null : this._raw.data;
  }
}

class AgentHandle {
  constructor(id, state) {
    this._id = id;
    this._state = state;
  }
  id() {
    return this._id;
  }
}

function findExistingAncestor(targetPath) {
  let cur = path.dirname(targetPath);
  while (true) {
    if (fs.existsSync(cur)) {
      return cur;
    }
    const next = path.dirname(cur);
    if (next === cur) {
      return null;
    }
    cur = next;
  }
}

function isInsideBase(canonPath, baseCanon) {
  if (canonPath === baseCanon) return true;
  const sep = baseCanon.endsWith(path.sep) ? "" : path.sep;
  return canonPath.startsWith(baseCanon + sep);
}

function resolveConfined(baseCanon, rootRel, relPath) {
  const normRoot = TinePath.normalize(rootRel);
  const normPath = TinePath.normalize(relPath);
  if (normRoot !== "." && normPath !== normRoot && !normPath.startsWith(`${normRoot}/`)) {
    throw new Error(
      `PermissionDenied: path '${normPath}' escapes narrowed directory '${normRoot}'`
    );
  }
  const joined = normPath === "." ? baseCanon : path.join(baseCanon, ...normPath.split("/"));
  if (fs.existsSync(joined)) {
    const canon = fs.realpathSync(joined);
    if (!isInsideBase(canon, baseCanon)) {
      throw new Error("PermissionDenied: symlink escapes capability root");
    }
  } else {
    const anc = findExistingAncestor(joined);
    if (anc !== null) {
      const canon = fs.realpathSync(anc);
      if (!isInsideBase(canon, baseCanon)) {
        throw new Error("PermissionDenied: parent symlink escapes capability root");
      }
    }
  }
  return joined;
}

function collectFilesRecursive(baseCanon, dirPath, out) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const ent of entries) {
    const full = path.join(dirPath, ent.name);
    if (ent.isDirectory()) {
      collectFilesRecursive(baseCanon, full, out);
    } else if (ent.isFile()) {
      const rel = path.relative(baseCanon, full).replace(/\\/g, "/");
      out.push(rel);
    }
  }
}

class FileCap {
  constructor(baseCanon, resolvedPath, writable) {
    this._baseCanon = baseCanon;
    this._path = resolvedPath;
    this._writable = writable;
  }
  path() {
    return this._path;
  }
  is_writable() {
    return this._writable;
  }
  read_only() {
    return new FileCap(this._baseCanon, this._path, false);
  }
  async read_to_string() {
    const target = resolveConfined(this._baseCanon, ".", this._path);
    return fs.readFileSync(target, "utf8");
  }
  async read() {
    const target = resolveConfined(this._baseCanon, ".", this._path);
    return Array.from(fs.readFileSync(target));
  }
}

class Dir {
  constructor(baseCanon, rootRel, writable) {
    this._baseCanon = baseCanon;
    this._root = rootRel;
    this._writable = writable;
  }
  is_writable() {
    return this._writable;
  }
  root() {
    return this._root;
  }
  read_only() {
    return new Dir(this._baseCanon, this._root, false);
  }
  async glob(pattern) {
    const resolvedPat = TinePath.join(this._root, pattern);
    const normRoot = TinePath.normalize(this._root);
    const rx = globToRegex(resolvedPat);
    const all = [];
    collectFilesRecursive(this._baseCanon, this._baseCanon, all);
    all.sort(cmpStr);
    return all.filter(
      (rel) =>
        (normRoot === "." || rel === normRoot || rel.startsWith(`${normRoot}/`)) &&
        rx.test(rel)
    );
  }
  async read_to_string(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    return fs.readFileSync(target, "utf8");
  }
  async read(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    return Array.from(fs.readFileSync(target));
  }
  async metadata(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    const st = fs.statSync(target);
    return { is_file: st.isFile(), is_dir: st.isDirectory(), len: st.size };
  }
  async exists(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    return fs.existsSync(target);
  }
  async read_dir(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    const entries = fs.readdirSync(target, { withFileTypes: true });
    entries.sort((a, b) => cmpStr(a.name, b.name));
    return entries.map((ent) => {
      const full = path.join(target, ent.name);
      const rel = path.relative(this._baseCanon, full).replace(/\\/g, "/");
      return {
        name: ent.name,
        path: rel,
        is_file: ent.isFile(),
        is_dir: ent.isDirectory(),
      };
    });
  }
  async file(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    resolveConfined(this._baseCanon, this._root, resolved);
    return new FileCap(this._baseCanon, resolved, this._writable);
  }
  async subdir(relPath) {
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
      throw new Error(`NotFound: directory not found: ${relPath}`);
    }
    return new Dir(this._baseCanon, resolved, this._writable);
  }
  async write(relPath, contents) {
    if (!this._writable) {
      throw new Error("PermissionDenied: cannot write using a read-only directory capability");
    }
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, String(contents), "utf8");
  }
  async write_bytes(relPath, bytes) {
    if (!this._writable) {
      throw new Error("PermissionDenied: cannot write using a read-only directory capability");
    }
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, Buffer.from(bytes));
  }
  async create_dir_all(relPath) {
    if (!this._writable) {
      throw new Error("PermissionDenied: cannot create directories using a read-only directory capability");
    }
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    fs.mkdirSync(target, { recursive: true });
  }
  async remove_file(relPath) {
    if (!this._writable) {
      throw new Error("PermissionDenied: cannot remove file using a read-only directory capability");
    }
    const resolved = TinePath.join(this._root, relPath);
    const target = resolveConfined(this._baseCanon, this._root, resolved);
    fs.unlinkSync(target);
  }
  async rename(fromRel, toRel) {
    if (!this._writable) {
      throw new Error("PermissionDenied: cannot rename using a read-only directory capability");
    }
    const resolvedFrom = TinePath.join(this._root, fromRel);
    const resolvedTo = TinePath.join(this._root, toRel);
    const tFrom = resolveConfined(this._baseCanon, this._root, resolvedFrom);
    const tTo = resolveConfined(this._baseCanon, this._root, resolvedTo);
    fs.mkdirSync(path.dirname(tTo), { recursive: true });
    fs.renameSync(tFrom, tTo);
  }
}

function replyForAgent(fixture, prompt) {
  const rules = fixture.agents || [];
  for (const rule of rules) {
    const needle = rule.prompt_contains ?? "";
    if (needle === "" || prompt.includes(needle)) {
      return new Report({
        found: Boolean(rule.found),
        summary: rule.summary ?? "",
        text: rule.text ?? "",
        status: rule.status ?? "ok",
        ok: rule.ok !== undefined ? Boolean(rule.ok) : true,
        data: rule.data === undefined ? null : rule.data,
      });
    }
  }
  throw new Error(`Host: no scripted reply in fixture for spawned agent prompt: ${prompt}`);
}

async function join_all(handles) {
  const out = [];
  for (const h of handles) {
    const st = h._state;
    const prompt = st.spawned.get(h.id());
    if (prompt === undefined) {
      out.push({ ok: false, error: `NotFound: unknown agent ${h.id()}` });
    } else {
      try {
        const rep = replyForAgent(st.fixture, prompt);
        out.push({ ok: true, value: rep });
      } catch (err) {
        out.push({ ok: false, error: String(err.message || err) });
      }
    }
  }
  return out;
}

async function join_any(handles) {
  if (!handles || handles.length === 0) {
    throw new Error("InvalidInput: join_any requires at least one AgentHandle");
  }
  const first = handles[0];
  const st = first._state;
  const prompt = st.spawned.get(first.id());
  if (prompt === undefined) {
    throw new Error(`NotFound: unknown agent ${first.id()}`);
  }
  const rep = replyForAgent(st.fixture, prompt);
  return [0, rep, handles.slice(1)];
}

function buildCx(config) {
  const repoBase = fs.realpathSync(config.repoDir);
  const workBase = fs.realpathSync(config.workDir);
  const fixture = config.fixture;

  const simState = {
    fixture,
    clockMs: BigInt(fixture.clock_seed ?? 1700000000000),
    rngState: BigInt.asUintN(64, BigInt(fixture.rand_seed ?? "0x74696e6572616e64")),
    nextAgentId: 1,
    spawned: new Map(),
    agentMessages: new Map(),
    transcript: String(fixture.transcript_initial ?? ""),
  };

  function nextRandU64() {
    simState.rngState = BigInt.asUintN(64, simState.rngState + 0x9e3779b97f4a7c15n);
    let z = simState.rngState;
    z = BigInt.asUintN(64, (z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n);
    z = BigInt.asUintN(64, (z ^ (z >> 27n)) * 0x94d049bb133111ebn);
    z = BigInt.asUintN(64, z ^ (z >> 31n));
    return z;
  }

  return {
    repo: new Dir(repoBase, ".", false),
    work: new Dir(workBase, ".", true),
    agents: {
      async spawn(task) {
        const prompt = typeof task === "string" ? task : String(task.prompt);
        const id = `agent-${simState.nextAgentId}`;
        simState.nextAgentId += 1;
        simState.spawned.set(id, prompt);
        return new AgentHandle(id, simState);
      },
      async send(handle, message) {
        const id = typeof handle === "string" ? handle : handle.id();
        const list = simState.agentMessages.get(id) ?? [];
        list.push(String(message));
        simState.agentMessages.set(id, list);
      },
      async wait(handle) {
        const id = typeof handle === "string" ? handle : handle.id();
        const prompt = simState.spawned.get(id);
        if (prompt === undefined) {
          throw new Error(`NotFound: unknown agent ${id}`);
        }
        return replyForAgent(fixture, prompt);
      },
    },
    judge: {
      async ask(state, questions) {
        const stateStr = String(state);
        const rules = fixture.judge || [];
        const verdicts = [];
        for (const qRaw of questions) {
          const q = String(qRaw);
          const rule = rules.find((r) => {
            const sc = r.state_contains ?? "";
            const qc = r.question_contains ?? "";
            return (sc === "" || stateStr.includes(sc)) && (qc === "" || q.includes(qc));
          });
          if (!rule) {
            throw new Error(`Host: no scripted judge reply for question: ${q}`);
          }
          verdicts.push({
            question: q,
            answer: Boolean(rule.answer),
            reason: String(rule.reason ?? ""),
          });
        }
        return {
          verdicts,
          all_yes() {
            return verdicts.length > 0 && verdicts.every((v) => v.answer);
          },
          any_yes() {
            return verdicts.some((v) => v.answer);
          },
          get(i) {
            return i >= 0 && i < verdicts.length ? verdicts[i] : null;
          },
          items() {
            return verdicts;
          },
          len() {
            return verdicts.length;
          },
          is_empty() {
            return verdicts.length === 0;
          },
        };
      },
    },
    exec: {
      async run(cmd, _timeoutS) {
        if (!fixture.allow_exec) {
          throw new Error("PermissionDenied: cx.exec is not granted at Tier 0");
        }
        const cmdStr = String(cmd);
        const rules = fixture.exec || [];
        const rule = rules.find((r) => {
          const cc = r.cmd_contains ?? "";
          return cc === "" || cmdStr.includes(cc);
        });
        if (!rule) {
          throw new Error(`Host: no scripted exec reply for cmd: ${cmdStr}`);
        }
        const exit_code = Number(rule.exit_code ?? 0);
        return {
          exit_code,
          stdout: String(rule.stdout ?? ""),
          stderr: String(rule.stderr ?? ""),
          success() {
            return exit_code === 0;
          },
        };
      },
    },
    transcript: {
      async read() {
        return simState.transcript;
      },
      async propose(newJson) {
        if (fixture.transcript_accept_propose !== false) {
          simState.transcript = String(newJson);
          return true;
        }
        return false;
      },
    },
    clock: {
      async now() {
        const val = simState.clockMs;
        simState.clockMs = BigInt.asUintN(64, simState.clockMs + 1n);
        return Number(val);
      },
    },
    rand: {
      async u64() {
        return nextRandU64();
      },
      async range(low, high) {
        const lo = BigInt(low);
        const hi = BigInt(high);
        if (lo >= hi) {
          throw new Error(`InvalidInput: rand.range requires low < high, got [${lo}, ${hi})`);
        }
        const span = hi - lo;
        const val = lo + (nextRandU64() % span);
        return Number(val);
      },
      async shuffle(items) {
        for (let i = items.length - 1; i >= 1; i--) {
          const j = await this.range(0, i + 1);
          const tmp = items[i];
          items[i] = items[j];
          items[j] = tmp;
        }
      },
    },
  };
}

// ============================================================================
// Baseline Solution Injection & Execution
// ============================================================================

// __TINE_BENCH_BASELINE_JS__

(async () => {
  const cfgPath = process.env.TINE_JS_CONFIG;
  if (!cfgPath) {
    throw new Error("missing TINE_JS_CONFIG");
  }
  const config = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
  const cx = buildCx(config);
  await run(cx);
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
