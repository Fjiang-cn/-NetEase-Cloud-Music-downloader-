/* 本地文件解析：PE 头、Python 静态分析、语法高亮与哈希。
   全部在浏览器内存里完成，文件不上传到任何服务器。 */

(function (global) {
  "use strict";

  const KEYWORDS = new Set([
    "and", "as", "assert", "async", "await", "break", "class", "continue", "def",
    "del", "elif", "else", "except", "finally", "for", "from", "global", "if",
    "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise",
    "return", "try", "while", "with", "yield", "True", "False", "None"
  ]);

  const STDLIB = new Set([
    "atexit", "base64", "bisect", "builtins", "calendar", "cmath", "collections",
    "concurrent", "configparser", "contextlib", "copy", "csv", "ctypes", "datetime",
    "decimal", "difflib", "enum", "errno", "functools", "getopt", "glob", "hashlib",
    "heapq", "hmac", "html", "http", "importlib", "inspect", "io", "itertools", "json",
    "logging", "math", "mimetypes", "os", "pathlib", "pickle", "platform", "pprint",
    "queue", "random", "re", "shutil", "signal", "socket", "sqlite3", "stat", "string",
    "struct", "subprocess", "sys", "tempfile", "threading", "time", "tkinter", "traceback",
    "types", "typing", "unittest", "urllib", "uuid", "webbrowser", "xml", "zipfile"
  ]);

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n < 0) return "--";
    if (n < 1024) return n + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let v = n / 1024, i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(v >= 100 ? 0 : 1) + " " + units[i];
  }

  async function sha256Hex(buffer) {
    if (!global.crypto || !global.crypto.subtle) return null;
    const digest = await global.crypto.subtle.digest("SHA-256", buffer);
    return Array.from(new Uint8Array(digest))
      .map(function (b) { return b.toString(16).padStart(2, "0"); })
      .join("");
  }

  /* 解析标准 PE32 / PE32+ 头。所有偏移按 PE 规范读取，失败时返回 null。 */
  function parsePE(buffer) {
    const bytes = new Uint8Array(buffer);
    const view = new DataView(buffer);
    if (bytes.length < 0x40) return null;
    if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) return null; // MZ

    const peOff = view.getUint32(0x3c, true);
    if (peOff + 24 > bytes.length) return null;
    if (bytes[peOff] !== 0x50 || bytes[peOff + 1] !== 0x45 ||
        bytes[peOff + 2] !== 0x00 || bytes[peOff + 3] !== 0x00) return null;

    const machine = view.getUint16(peOff + 4, true);
    const sectionCount = view.getUint16(peOff + 6, true);
    const timestamp = view.getUint32(peOff + 8, true);
    const optSize = view.getUint16(peOff + 20, true);
    const characteristics = view.getUint16(peOff + 22, true);
    const optOff = peOff + 24;
    if (optOff + optSize > bytes.length || optSize < 2) return null;

    const magic = view.getUint16(optOff, true);
    const isPE32Plus = magic === 0x20b;
    const sizeOfImage = optOff + 60 <= bytes.length ? view.getUint32(optOff + 56, true) : 0;
    const sizeOfHeaders = optOff + 64 <= bytes.length ? view.getUint32(optOff + 60, true) : 0;

    const machineMap = {
      0x014c: "x86 (i386)",
      0x8664: "x86-64 (AMD64)",
      0xaa64: "ARM64",
      0x01c4: "ARM"
    };

    const sections = [];
    const secBase = optOff + optSize;
    for (let i = 0; i < sectionCount; i++) {
      const o = secBase + i * 40;
      if (o + 40 > bytes.length) break;
      let name = "";
      for (let k = 0; k < 8; k++) {
        const c = bytes[o + k];
        if (c === 0) break;
        name += String.fromCharCode(c);
      }
      sections.push({
        name: name,
        virtualSize: view.getUint32(o + 8, true),
        virtualAddress: view.getUint32(o + 12, true),
        rawSize: view.getUint32(o + 16, true),
        rawPointer: view.getUint32(o + 20, true)
      });
    }

    const date = timestamp ? new Date(timestamp * 1000) : null;
    return {
      mz: "MZ",
      peOffset: peOff,
      peSignature: "PE\\0\\0",
      machine: machine,
      machineLabel: machineMap[machine] || "0x" + machine.toString(16),
      sectionCount: sectionCount,
      timestamp: timestamp,
      buildTime: date && !isNaN(date.getTime()) ? date.toISOString().replace("T", " ").slice(0, 16) + " UTC" : "--",
      format: isPE32Plus ? "PE32+" : "PE32",
      sizeOfImage: sizeOfImage,
      sizeOfHeaders: sizeOfHeaders,
      characteristics: "0x" + characteristics.toString(16),
      sections: sections
    };
  }

  /* Python 静态分析：不执行代码，只统计结构与依赖 */
  function analyzePython(text) {
    const lines = text.split(/\r?\n/);
    const imports = new Set();
    const urls = new Set();
    let defs = 0, classes = 0, comments = 0;
    const flags = new Set();

    lines.forEach(function (line) {
      const trimmed = line.trim();
      if (trimmed.startsWith("#")) comments++;
      if (/^def\s+/.test(trimmed)) defs++;
      if (/^class\s+/.test(trimmed)) classes++;

      const imp = trimmed.match(/^(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))/);
      if (imp) {
        const mod = (imp[1] || imp[2] || "").split(".")[0];
        if (mod) imports.add(mod);
      }
      const urlMatches = line.match(/https?:\/\/[^\s"'<>)]+/g);
      if (urlMatches) urlMatches.forEach(function (u) { urls.add(u.replace(/[.,;]+$/, "")); });
    });

    const thirdParty = [];
    const stdlib = [];
    imports.forEach(function (m) {
      if (STDLIB.has(m)) stdlib.push(m);
      else thirdParty.push(m);
    });

    if (/requests\.|urllib|http\.client/.test(text)) flags.add("发起网络请求");
    if (/input\(|Prompt\.ask/.test(text)) flags.add("等待终端输入");
    if (/tkinter|filedialog/.test(text)) flags.add("调用桌面文件对话框");
    if (/subprocess|os\.startfile|webbrowser\.open/.test(text)) flags.add("启动外部程序");
    if (/open\(.*["']w/.test(text)) flags.add("写入本地文件");
    if (/ctypes/.test(text)) flags.add("调用 Windows API");

    return {
      lines: lines.length,
      chars: text.length,
      bytes: new TextEncoder().encode(text).length,
      defs: defs,
      classes: classes,
      comments: comments,
      stdlib: stdlib.sort(),
      thirdParty: thirdParty.sort(),
      urls: Array.from(urls),
      flags: Array.from(flags)
    };
  }

  /* 轻量 Python 词法高亮：逐字符扫描，避免注释与字符串互相干扰 */
  function highlightLine(line) {
    let out = "", i = 0;
    const n = line.length;
    while (i < n) {
      const ch = line[i];
      if (ch === "#") {
        out += '<span class="tok-com">' + escapeHtml(line.slice(i)) + "</span>";
        break;
      }
      if (ch === '"' || ch === "'") {
        const quote = ch;
        const triple = line.slice(i, i + 3) === quote.repeat(3);
        const delim = triple ? quote.repeat(3) : quote;
        let j = i + delim.length;
        while (j < n) {
          if (line[j] === "\\") { j += 2; continue; }
          if (line.slice(j, j + delim.length) === delim) { j += delim.length; break; }
          j++;
        }
        out += '<span class="tok-str">' + escapeHtml(line.slice(i, j)) + "</span>";
        i = j;
        continue;
      }
      if (/[0-9]/.test(ch) && (i === 0 || !/[A-Za-z_]/.test(line[i - 1]))) {
        let j = i;
        while (j < n && /[0-9._a-fA-FxX]/.test(line[j])) j++;
        out += '<span class="tok-num">' + escapeHtml(line.slice(i, j)) + "</span>";
        i = j;
        continue;
      }
      if (/[A-Za-z_]/.test(ch)) {
        let j = i;
        while (j < n && /[A-Za-z0-9_]/.test(line[j])) j++;
        const word = line.slice(i, j);
        let cls = "";
        if (KEYWORDS.has(word)) cls = "tok-kw";
        else if (line[j] === "(") cls = "tok-fn";
        out += cls ? '<span class="' + cls + '">' + escapeHtml(word) + "</span>" : escapeHtml(word);
        i = j;
        continue;
      }
      if (ch === "@" && /[A-Za-z_]/.test(line[i + 1] || "")) {
        let j = i + 1;
        while (j < n && /[A-Za-z0-9_.]/.test(line[j])) j++;
        out += '<span class="tok-dec">' + escapeHtml(line.slice(i, j)) + "</span>";
        i = j;
        continue;
      }
      out += escapeHtml(ch);
      i++;
    }
    return out || " ";
  }

  function renderCode(text) {
    return text.split(/\r?\n/).map(function (line, idx) {
      return '<div class="code-line"><span class="code-line__no">' +
        (idx + 1) + '</span><span class="code-line__src">' +
        highlightLine(line) + "</span></div>";
    }).join("");
  }

  global.FileLab = {
    escapeHtml: escapeHtml,
    formatBytes: formatBytes,
    sha256Hex: sha256Hex,
    parsePE: parsePE,
    analyzePython: analyzePython,
    renderCode: renderCode
  };
})(window);
