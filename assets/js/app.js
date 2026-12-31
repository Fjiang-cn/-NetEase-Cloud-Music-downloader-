/* 文件台交互：样本装载、拖拽上传、预览、静态分析、终端演示与本地启动脚本。
   所有解析都在浏览器本地完成，不发送任何文件。 */

(function () {
  "use strict";

  const L = window.FileLab;
  const $ = function (s) { return document.querySelector(s); };

  const state = {
    files: [],
    activeId: null,
    tab: "preview",
    termHistory: []
  };

  const fileListEl = $("#file-list");
  const viewPreview = $("#view-preview");
  const viewRuntime = $("#view-runtime");
  const viewLimits = $("#view-limits");
  const dropzone = $("#dropzone");
  const fileInput = $("#file-input");
  const statusEl = $("#status-line");

  function setStatus(msg, kind) {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = "chip" + (kind ? " chip--" + kind : "");
  }

  function esc(s) { return L.escapeHtml(s); }

  function keyOf(name) { return name.toLowerCase(); }

  function detectKind(name) {
    const low = keyOf(name);
    if (low.endsWith(".py")) return "py";
    if (low.endsWith(".exe") || low.endsWith(".dll")) return "exe";
    return "text";
  }

  function makeEntry(opts) {
    return {
      id: opts.id,
      name: opts.name,
      kind: opts.kind,
      size: opts.size || 0,
      buffer: opts.buffer || null,
      text: opts.text || "",
      pe: opts.pe || null,
      manifest: opts.manifest || null,
      analysis: opts.analysis || null,
      sha: opts.sha || "",
      downloadUrl: opts.downloadUrl || "",
      sample: !!opts.sample
    };
  }

  /* 依次尝试若干相对路径，兼容本地目录与 GitHub 仓库根目录两种布局 */
  async function fetchFirst(paths) {
    for (const p of paths) {
      try {
        const r = await fetch(p);
        if (r.ok) return { url: p, text: await r.text() };
      } catch (err) { /* 继续尝试下一个路径 */ }
    }
    return null;
  }

  /* 装载真实样本：2.5.py 全文与 2.5.exe 的预计算 PE 清单 */
  async function loadSamples() {
    setStatus("正在读取项目样本…");
    const py = await fetchFirst(["./samples/2.5.py", "./2.5.py"]);
    if (py) {
      const pyBuf = new TextEncoder().encode(py.text).buffer;
      state.files.push(makeEntry({
        id: "sample-py",
        name: "2.5.py",
        kind: "py",
        size: pyBuf.byteLength,
        buffer: pyBuf,
        text: py.text,
        analysis: L.analyzePython(py.text),
        sha: await L.sha256Hex(pyBuf) || "需在 HTTPS 下计算",
        downloadUrl: py.url,
        sample: true
      }));
    } else {
      setStatus("2.5.py 未找到，拖入文件即可使用", "warn");
    }

    try {
      const mResp = await fetch("./samples/manifest.json");
      if (mResp.ok) {
        const manifest = await mResp.json();
        const e = manifest.exe;
        let exeUrl = "";
        for (const p of ["./samples/2.5.exe", "./dist/2.5.exe"]) {
          try {
            const head = await fetch(p, { method: "HEAD" });
            if (head.ok) { exeUrl = p; break; }
          } catch (err) { /* 二进制未随站点提供 */ }
        }
        state.files.push(makeEntry({
          id: "sample-exe",
          name: e.name,
          kind: "exe",
          size: e.size,
          pe: e,
          manifest: manifest,
          sha: e.sha256,
          downloadUrl: exeUrl,
          sample: true
        }));
      }
    } catch (err) {
      // 清单缺失时仍允许用户上传自己的 exe
    }

    if (!state.files.length) {
      setStatus("样本未加载，直接拖入 .py 或 .exe 即可", "warn");
    } else {
      state.activeId = state.files[0].id;
      setStatus("样本已就绪 · " + state.files.length + " 个文件", "ok");
    }
    renderAll();
  }

  /* 用户上传：在内存中解析，不上传网络 */
  async function ingestFiles(fileList) {
    const incoming = Array.from(fileList || []);
    if (!incoming.length) return;
    setStatus("正在本地解析 " + incoming.length + " 个文件…");

    for (const f of incoming) {
      const kind = detectKind(f.name);
      if (kind === "text" && f.size > 4 * 1024 * 1024) {
        setStatus(f.name + " 不是 .py / .exe，且超过 4MB，已跳过", "warn");
        continue;
      }
      if (f.size > 150 * 1024 * 1024) {
        setStatus(f.name + " 超过 150MB，浏览器内存可能不足，已跳过", "warn");
        continue;
      }
      try {
        const buf = await f.arrayBuffer();
        const entry = makeEntry({
          id: "up-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7),
          name: f.name,
          kind: kind,
          size: f.size,
          buffer: buf,
          sha: await L.sha256Hex(buf) || "需在 HTTPS / localhost 下计算"
        });
        if (kind === "py" || kind === "text") {
          entry.text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
          if (kind === "py") entry.analysis = L.analyzePython(entry.text);
        } else if (kind === "exe") {
          entry.pe = L.parsePE(buf);
        }
        // 同一文件名替换旧的上传项，避免列表无限变长
        state.files = state.files.filter(function (x) {
          return !(x.name === entry.name && !x.sample);
        });
        state.files.push(entry);
        state.activeId = entry.id;
        setStatus("已解析 " + entry.name + " · 仅存于当前页面内存", "ok");
      } catch (err) {
        setStatus("读取 " + f.name + " 失败：" + err.message, "warn");
      }
    }
    renderAll();
  }

  function activeFile() {
    return state.files.find(function (f) { return f.id === state.activeId; }) || null;
  }

  function renderFileList() {
    const countEl = $("#rail-count");
    if (countEl) countEl.textContent = String(state.files.length);
    if (!state.files.length) {
      fileListEl.innerHTML = '<li class="prose">还没有文件。拖入 .py 或 .exe 开始。</li>';
      return;
    }
    fileListEl.innerHTML = state.files.map(function (f) {
      const badge = f.kind === "py" ? "PY" : f.kind === "exe" ? "EXE" : "TXT";
      const tag = f.sample ? " · 内置样本" : " · 本地上传";
      return '<li><button type="button" class="file-item" data-id="' + esc(f.id) + '"' +
        ' aria-current="' + (f.id === state.activeId ? "true" : "false") + '">' +
        '<span class="file-item__badge">' + badge + '</span>' +
        '<span><span class="file-item__name">' + esc(f.name) + '</span>' +
        '<span class="file-item__size">' + L.formatBytes(f.size) + tag + '</span></span>' +
        '</button></li>';
    }).join("");

    fileListEl.querySelectorAll(".file-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeId = btn.getAttribute("data-id");
        renderAll();
      });
    });
  }

  function renderPreview(f) {
    if (!f) {
      viewPreview.innerHTML = '<p class="prose">从左侧选择一个文件，或直接拖入新的 .py / .exe。</p>';
      return;
    }
    if (f.kind === "py" || f.kind === "text") {
      const isPy = f.kind === "py";
      viewPreview.innerHTML =
        '<div class="file-head"><div>' +
        '<h2 class="file-head__title">' + esc(f.name) + '</h2>' +
        '<p class="file-head__desc">' + (isPy ? "Python 源码 · 逐行高亮在浏览器本地完成" : "纯文本预览") + '</p>' +
        '</div><span class="chip">' + L.formatBytes(f.size) + '</span></div>' +
        '<div class="stat-grid">' +
        stat("行数", f.analysis ? f.analysis.lines : f.text.split(/\r?\n/).length) +
        stat("函数", f.analysis ? f.analysis.defs : "--") +
        stat("类", f.analysis ? f.analysis.classes : "--") +
        stat("SHA-256", f.sha ? f.sha.slice(0, 16) + "…" : "--") +
        '</div>' +
        '<div class="code-frame"><div class="code-frame__bar"><span>UTF-8</span>' +
        '<button type="button" class="term-key" id="copy-source">复制源码</button></div>' +
        '<div class="code-frame__body">' + L.renderCode(f.text) + '</div></div>';

      const copyBtn = $("#copy-source");
      if (copyBtn) copyBtn.addEventListener("click", async function () {
        try {
          await navigator.clipboard.writeText(f.text);
          copyBtn.textContent = "已复制";
          setTimeout(function () { copyBtn.textContent = "复制源码"; }, 1600);
        } catch (err) {
          copyBtn.textContent = "复制失败";
          setTimeout(function () { copyBtn.textContent = "复制源码"; }, 1600);
        }
      });
      return;
    }

    // exe / dll：PE 结构视图
    const pe = f.pe;
    if (!pe) {
      viewPreview.innerHTML =
        '<div class="file-head"><div><h2 class="file-head__title">' + esc(f.name) + '</h2>' +
        '<p class="file-head__desc">未能识别为有效的 PE 可执行文件</p></div>' +
        '<span class="chip chip--warn">格式异常</span></div>' +
        '<p class="prose">文件头里没有找到 MZ 与 PE\\0\\0 标记。请确认上传的是 Windows 32/64 位可执行文件。</p>';
      return;
    }

    const secRows = (pe.sections || []).map(function (s) {
      return "<tr><th>" + esc(s.name || "(无名称)") + "</th><td>" +
        "虚拟地址 0x" + s.virtualAddress.toString(16) + " · 原始大小 " +
        L.formatBytes(s.rawSize) + " · 偏移 0x" + s.rawPointer.toString(16) +
        "</td></tr>";
    }).join("");

    viewPreview.innerHTML =
      '<div class="file-head"><div>' +
      '<h2 class="file-head__title">' + esc(f.name) + '</h2>' +
      '<p class="file-head__desc">Windows PE 可执行文件 · 只解析文件头，不执行</p>' +
      '</div><span class="chip chip--ok">' + esc(pe.format) + '</span></div>' +
      '<div class="stat-grid">' +
      stat("文件大小", L.formatBytes(f.size)) +
      stat("目标架构", pe.machineLabel) +
      stat("节区数量", pe.sectionCount) +
      stat("构建时间", pe.buildTime) +
      '</div>' +
      '<table class="kv-table"><tbody>' +
      kv("DOS 头", pe.mz) +
      kv("PE 头偏移", "0x" + pe.peOffset.toString(16)) +
      kv("PE 签名", "PE\\0\\0") +
      kv("节表", pe.sectionCount + " 个") +
      kv("镜像大小", L.formatBytes(pe.sizeOfImage)) +
      kv("特征标志", pe.characteristics) +
      kv("SHA-256", f.sha || "--") +
      '</tbody></table>' +
      '<div class="divider"></div>' +
      '<h3 class="block-title">节表</h3>' +
      '<table class="kv-table"><tbody>' + secRows + '</tbody></table>' +
      '<div class="divider"></div>' +
      '<div class="notice notice--cool">这些数值来自文件头，和是否安全、能否运行无关。浏览器没有本地进程执行权限，PE 文件在此只能查看结构、校验哈希与下载。</div>';
  }

  function stat(label, value) {
    return '<div class="stat"><span class="stat__label">' + esc(label) +
      '</span><span class="stat__value">' + esc(String(value)) + '</span></div>';
  }

  function kv(k, v) {
    return "<tr><th>" + esc(k) + "</th><td>" + esc(String(v)) + "</td></tr>";
  }

  /* 运行与调用：区分浏览器真实可做、界面演示与必须回到本机的部分 */
  function renderRuntime(f) {
    if (!f) {
      viewRuntime.innerHTML = '<p class="prose">先选择一个文件。</p>';
      return;
    }

    if (f.kind === "py") {
      const a = f.analysis || L.analyzePython(f.text);
      const depLine = a.thirdParty.length ? "pip install " + a.thirdParty.join(" ") : "# 没有检测到第三方依赖";
      const flagsHtml = a.flags.length
        ? a.flags.map(function (x) { return '<span class="chip chip--warn">' + esc(x) + "</span>"; }).join(" ")
        : '<span class="chip chip--ok">未发现明显系统级调用</span>';
      const urlsHtml = a.urls.slice(0, 6).map(function (u) {
        return "<li><code>" + esc(u) + "</code></li>";
      }).join("");

      viewRuntime.innerHTML =
        '<div class="file-head"><div>' +
        '<h2 class="file-head__title">在浏览器里能做什么</h2>' +
        '<p class="file-head__desc">' + esc(f.name) + ' · 静态解析与界面演示，不执行原始代码</p>' +
        '</div><span class="chip chip--warn">非真实执行</span></div>' +

        '<div class="notice">浏览器沙箱不能运行 CPython 解释器，也不能让 <code>requests</code>、<code>rich</code>、<code>tkinter</code> 访问本机网络与弹窗。下面给出的是真实的结构分析，以及在本机真正跑起来的命令。</div>' +
        '<div class="divider"></div>' +

        '<h3 class="block-title">静态扫描结果</h3>' +
        '<div class="stat-grid">' +
        stat("代码行", a.lines) +
        stat("函数定义", a.defs) +
        stat("标准库模块", a.stdlib.length) +
        stat("第三方依赖", a.thirdParty.length) +
        '</div>' +
        '<p class="prose">第三方依赖：<code>' + esc(a.thirdParty.join(", ") || "无") + '</code></p>' +
        '<p class="prose">行为线索：' + flagsHtml + '</p>' +
        (urlsHtml ? '<p class="prose">代码中出现的接口地址：</p><ul>' + urlsHtml + '</ul>' : "") +

        '<div class="divider"></div>' +
        '<h3 class="block-title">本机运行</h3>' +
        '<p class="prose">在 <code>2.5.py</code> 所在目录打开终端，依次执行：</p>' +
        '<code class="cmd">' + esc(depLine) + "\npython " + esc(f.name) + '</code>' +
        '<p class="prose">也可以直接下载一键启动脚本，双击运行（会先装依赖再启动）：</p>' +
        '<button type="button" class="action-btn action-btn--primary" id="download-bat">' +
        '<span>下载一键启动脚本</span><span class="action-btn__arrow">.bat</span></button>' +

        '<div class="divider"></div>' +
        '<h3 class="block-title">菜单交互演示</h3>' +
        '<p class="prose">下方按源码里的真实菜单项做成可点击预览，用来看功能入口与对应源码位置。输入不会发给任何接口，也不会下载文件。</p>' +
        '<div class="terminal">' +
        '<div class="terminal__bar"><span>2.5.py · 菜单演示</span><span>只读预览</span></div>' +
        '<div class="terminal__screen" id="term-screen" aria-live="polite"></div>' +
        '<div class="terminal__menu" id="term-menu"></div>' +
        '</div>';

      $("#download-bat").addEventListener("click", function () {
        const script =
          "@echo off\r\n" +
          "chcp 65001 >nul\r\n" +
          "cd /d \"%~dp0\"\r\n" +
          "echo Installing dependencies...\r\n" +
          "python -m pip install " + a.thirdParty.join(" ") + "\r\n" +
          "echo Starting 2.5.py...\r\n" +
          "python \"" + f.name + "\"\r\n" +
          "pause\r\n";
        downloadBlob(script, "run-" + f.name.replace(/\.py$/i, "") + ".bat", "application/octet-stream");
      });

      initTerminal();
      return;
    }

    // exe / dll
    viewRuntime.innerHTML =
      '<div class="file-head"><div>' +
      '<h2 class="file-head__title">调用方式</h2>' +
      '<p class="file-head__desc">' + esc(f.name) + ' · Windows 可执行文件</p>' +
      '</div><span class="chip chip--warn">浏览器不可执行</span></div>' +

      '<div class="notice">浏览器禁止执行本地 .exe，也不能在未经你明确下载的情况下启动外部进程。这是操作系统的沙箱边界，网页无法绕过。要真正使用它，请把文件下载到本机后运行。</div>' +
      '<div class="divider"></div>' +
      '<h3 class="block-title">在本机运行</h3>' +
      '<p class="prose">最简单的方式是双击 <code>' + esc(f.name) + '</code>。它是命令行程序，窗口出现后按数字选择功能：</p>' +
      '<code class="cmd">1  按歌曲名称下载\n2  按歌手名称下载\n3  设置多线程下载数量\n4  设置结果展示数量上限\n5  在线播放\n0  退出</code>' +
      '<p class="prose">也可以在文件所在目录打开终端，用命令行启动并保留输出：</p>' +
      '<code class="cmd">' + esc(f.name) + '</code>' +
      '<div class="divider"></div>' +
      (f.downloadUrl
        ? '<div class="action-row"><a class="action-btn action-btn--primary" href="' + esc(f.downloadUrl) + '" download="' + esc(f.name) + '">' +
          '<span>下载 ' + esc(f.name) + '</span><span class="action-btn__arrow">↓</span></a></div>'
        : '<div class="notice notice--cool">站点只附带了这份 exe 的文件头清单和 SHA-256，没有放 17MB 二进制。要校验或运行，请从本机的 dist 目录上传同名文件，或直接用左侧上传任意 exe。</div>') +
      (f.sha ? '<p class="prose">SHA-256：<code>' + esc(f.sha) + '</code></p>' : "") +
      '<div class="divider"></div>' +
      '<div class="notice notice--cool">如果这个 exe 是从别的电脑拷来的，先用上面的哈希和来源核对一遍再运行。网页里给出的哈希只对应当前这个文件，不保证后续版本一致。</div>';
  }

  function initTerminal() {
    const screen = $("#term-screen");
    const menu = $("#term-menu");
    if (!screen || !menu) return;

    const menuItems = [
      { k: "1", title: "按歌曲名称下载", detail: "search_songs() -> _search_songs_paged() -> run_downloads()", note: "搜索接口最多 100 条/页，超过会分页；支持多线程与分段 Range 下载。" },
      { k: "2", title: "按歌手名称下载", detail: "search_artists() -> artist_songs() -> artist_album_songs()", note: "热门榜最多 50 首，不够时按专辑补齐。" },
      { k: "3", title: "设置多线程下载数量", detail: "set_threads() · CONFIG.threads = 1..10", note: "默认 4 线程，改完立即对后续下载生效。" },
      { k: "4", title: "设置结果展示数量上限", detail: "set_display_limit() · CONFIG.display_limit", note: "默认 100，只控制展示条数，和本次下载数量分开。" },
      { k: "5", title: "在线播放", detail: "online_play() -> download_for_play() -> launch_player()", note: "下到临时目录后交给 wmplayer.exe 或系统默认播放器，退出自动清理。" },
      { k: "0", title: "退出", detail: "close_play_tmp() · console.print('再见。')", note: "清理 .play_tmp 临时目录后结束。" }
    ];

    function print(lines) {
      screen.innerHTML = "";
      state.termHistory.concat(lines).slice(-28).forEach(function (row) {
        const div = document.createElement("div");
        div.className = "terminal__line" + (row.cls ? " terminal__line--" + row.cls : "");
        div.textContent = row.text;
        screen.appendChild(div);
      });
      screen.scrollTop = screen.scrollHeight;
    }

    function boot() {
      state.termHistory = [
        { text: "   _____ _                  __  ___         _     ", cls: "accent" },
        { text: "  / __(_|_)__ ____  ___ _  /  |/  /_ _____ (_)___", cls: "accent" },
        { text: " / _// / / _ `/ _ \\/ _ `/ / /|_/ / // (_-</ / __/", cls: "accent" },
        { text: "/_/_/ /_/\\__,_/_//_/\\_, / /_/  /_/\\__,_/___/_/\\__/", cls: "accent" },
        { text: "原作者 Fjiang", cls: "muted" },
        { text: "[演示模式] 下面是 2.5.py 的真实菜单结构，点击编号查看对应函数。", cls: "warn" },
        { text: "", cls: "" }
      ];
      menuItems.forEach(function (m) {
        state.termHistory.push({ text: "  [" + m.k + "] " + m.title, cls: m.k === "0" ? "muted" : "accent" });
      });
      print([]);
    }

    menu.innerHTML = menuItems.map(function (m) {
      return '<button type="button" class="term-key" data-k="' + m.k + '">[' + m.k + ']</button>';
    }).join("");

    function select(key) {
      const item = menuItems.find(function (m) { return m.k === key; });
      if (!item) return;
      state.termHistory.push({ text: "> " + key, cls: "" });
      state.termHistory.push({ text: "  " + item.title, cls: "accent" });
      state.termHistory.push({ text: "  入口：" + item.detail, cls: "" });
      state.termHistory.push({ text: "  说明：" + item.note, cls: "muted" });
      if (key === "0") state.termHistory.push({ text: "  [演示结束] 回到本机运行才能真的退出程序。", cls: "warn" });
      print([]);
    }

    menu.querySelectorAll(".term-key").forEach(function (btn) {
      btn.addEventListener("click", function () { select(btn.getAttribute("data-k")); });
    });

    boot();
  }

  function renderLimits() {
    viewLimits.innerHTML =
      '<div class="file-head"><div>' +
      '<h2 class="file-head__title">浏览器里的能力边界</h2>' +
      '<p class="file-head__desc">说清楚哪些能直接做，哪些必须回到本机</p>' +
      '</div><span class="chip">纯前端 · 无后端</span></div>' +
      '<table class="matrix"><thead><tr><th>操作</th><th>.py</th><th>.exe</th><th>说明</th></tr></thead><tbody>' +
      "<tr><td>上传与本地预览</td><td><span class=\"state state--yes\">可以</span></td><td><span class=\"state state--yes\">可以</span></td><td>文件只留在当前页面内存，刷新即清空。</td></tr>" +
      "<tr><td>源码高亮 / 结构解析</td><td><span class=\"state state--yes\">可以</span></td><td><span class=\"state state--yes\">可以</span></td><td>Python 统计依赖与函数；exe 读 PE 头与节表。</td></tr>" +
      "<tr><td>SHA-256 校验</td><td><span class=\"state state--yes\">可以</span></td><td><span class=\"state state--yes\">可以</span></td><td>依赖 Web Crypto，需要 HTTPS 或 localhost。</td></tr>" +
      "<tr><td>下载原文件</td><td><span class=\"state state--yes\">可以</span></td><td><span class=\"state state--yes\">可以</span></td><td>内置样本可直接下载，上传文件用浏览器另存。</td></tr>" +
      "<tr><td>在浏览器内真实执行</td><td><span class=\"state state--no\">不行</span></td><td><span class=\"state state--no\">不行</span></td><td>沙箱没有 CPython、没有本地进程和网络接口。</td></tr>" +
      "<tr><td>菜单交互演示</td><td><span class=\"state state--part\">演示</span></td><td><span class=\"state state--no\">不适用</span></td><td>按真实源码菜单做的只读预览，不产生副作用。</td></tr>" +
      "<tr><td>本机运行</td><td><span class=\"state state--yes\">可以</span></td><td><span class=\"state state--yes\">可以</span></td><td>页面提供精确命令与一键 .bat 启动脚本。</td></tr>" +
      "</tbody></table>" +
      '<div class="divider"></div>' +
      '<h3 class="block-title">为什么不能在网页里跑这个下载器</h3>' +
      '<p class="prose">2.5.py 依赖 <code>requests</code>、<code>rich</code>、<code>tkinter</code> 和 Windows 控制台 API，还要向网易云接口发请求、写本地 MP3、调用系统播放器。浏览器里的 JavaScript 没有这些能力；Pyodide 虽然能在网页里跑一部分 Python，但既装不了 <code>rich</code> 这样的终端库，也不能绕过跨域限制去请求第三方接口。</p>' +
      '<p class="prose">所以这个页面把能做的部分做实：读取、解析、校验、生成启动命令。真正下载歌曲这件事，交回你自己的电脑。</p>';
  }

  function downloadBlob(text, name, mime) {
    const blob = new Blob([text], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 800);
  }

  function renderAll() {
    renderFileList();
    const f = activeFile();
    if (state.tab === "preview") {
      viewPreview.hidden = false; viewRuntime.hidden = true; viewLimits.hidden = true;
      renderPreview(f);
    } else if (state.tab === "runtime") {
      viewPreview.hidden = true; viewRuntime.hidden = false; viewLimits.hidden = true;
      renderRuntime(f);
    } else {
      viewPreview.hidden = true; viewRuntime.hidden = true; viewLimits.hidden = false;
      renderLimits();
    }

    const hasDownload = !!(f && (f.downloadUrl || f.buffer));
    const dlBtn = $("#download-active");
    if (dlBtn) {
      dlBtn.disabled = !hasDownload;
      dlBtn.onclick = function () {
        if (!f) return;
        if (f.downloadUrl) {
          const a = document.createElement("a");
          a.href = f.downloadUrl;
          a.download = f.name;
          document.body.appendChild(a);
          a.click();
          a.remove();
        } else if (f.buffer) {
          downloadBlob(f.buffer, f.name, "application/octet-stream");
        }
      };
    }
    const switchBtn = $("#jump-runtime");
    if (switchBtn) switchBtn.onclick = function () { setTab("runtime"); };
  }

  function setTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".tab").forEach(function (btn) {
      btn.setAttribute("aria-selected", btn.getAttribute("data-tab") === tab ? "true" : "false");
    });
    renderAll();
  }

  // 拖拽与点击上传
  if (dropzone && fileInput) {
    dropzone.addEventListener("dragover", function (e) {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", function () {
      dropzone.classList.remove("is-dragover");
    });
    dropzone.addEventListener("drop", function (e) {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      ingestFiles(e.dataTransfer.files);
    });
    fileInput.addEventListener("change", function () {
      ingestFiles(fileInput.files);
      fileInput.value = "";
    });
  }

  document.querySelectorAll(".tab").forEach(function (btn) {
    btn.addEventListener("click", function () { setTab(btn.getAttribute("data-tab")); });
  });

  // 动效开关
  const motionBtn = $("#motion-toggle");
  if (motionBtn) {
    let off = false;
    try { off = localStorage.getItem("refract-motion-off") === "1"; } catch (e) { off = false; }
    function applyMotion() {
      document.body.classList.toggle("motion-off", off);
      motionBtn.setAttribute("aria-pressed", off ? "true" : "false");
      motionBtn.textContent = off ? "动效：关" : "动效：开";
      document.dispatchEvent(new Event("motion-toggle"));
    }
    applyMotion();
    motionBtn.addEventListener("click", function () {
      off = !off;
      try { localStorage.setItem("refract-motion-off", off ? "1" : "0"); } catch (e) {}
      applyMotion();
    });
  }

  // 入场编排
  const reveals = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-in");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08 });
    reveals.forEach(function (el) { io.observe(el); });
  } else {
    reveals.forEach(function (el) { el.classList.add("is-in"); });
  }

  loadSamples();
})();
