/* 液态玻璃透镜与细腻粒子引擎（原生 Canvas 2D，无外部依赖）
   层次：远景光团 -> 折射采样 -> 液态形变 -> 边缘色散 -> 镜面高光 -> 粒子。 */

(function () {
  "use strict";

  const lensCanvas = document.getElementById("lens-canvas");
  const particleCanvas = document.getElementById("particle-canvas");
  const lensBox = document.getElementById("lens");
  if (!lensCanvas || !particleCanvas || !lensBox) return;

  const lctx = lensCanvas.getContext("2d");
  const pctx = particleCanvas.getContext("2d");
  if (!lctx || !pctx) return;

  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const env = document.createElement("canvas");
  const ectx = env.getContext("2d");

  let W = 0, H = 0, PW = 0, PH = 0, dpr = 1;
  let t = 0;
  let running = true;
  let rafId = 0;

  // 指针在透镜内的归一化位置，带平滑插值
  const pointer = { x: 0.5, y: 0.5, tx: 0.5, ty: 0.5, active: false, strength: 0 };

  const particles = [];
  const PARTICLE_COUNT = 68;

  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    const lr = lensBox.getBoundingClientRect();
    W = Math.max(1, Math.round(lr.width));
    H = Math.max(1, Math.round(lr.height));
    lensCanvas.width = Math.round(W * dpr);
    lensCanvas.height = Math.round(H * dpr);
    lctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    env.width = Math.round(W * dpr);
    env.height = Math.round(H * dpr);
    ectx.setTransform(dpr, 0, 0, dpr, 0, 0);

    PW = window.innerWidth;
    PH = window.innerHeight;
    particleCanvas.width = Math.round(PW * dpr);
    particleCanvas.height = Math.round(PH * dpr);
    pctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    if (!particles.length) initParticles();
  }

  function initParticles() {
    for (let i = 0; i < PARTICLE_COUNT; i++) {
      particles.push({
        x: Math.random() * PW,
        y: Math.random() * PH,
        vx: (Math.random() - 0.5) * 0.16,
        vy: (Math.random() - 0.5) * 0.14 - 0.03,
        r: 0.5 + Math.random() * 1.25,
        a: 0.08 + Math.random() * 0.24,
        phase: Math.random() * Math.PI * 2,
        warm: Math.random() < 0.26
      });
    }
  }

  /* 离屏光学环境：透镜后方被折射的光源与细密刻线 */
  function paintEnvironment(time) {
    ectx.clearRect(0, 0, W, H);
    ectx.fillStyle = "#0b1216";
    ectx.fillRect(0, 0, W, H);

    const blobs = [
      { x: 0.24 + Math.sin(time * 0.21) * 0.05, y: 0.28 + Math.cos(time * 0.17) * 0.04,
        r: 0.52, c: "rgba(127, 179, 189, 0.34)" },
      { x: 0.74 + Math.cos(time * 0.14) * 0.05, y: 0.34 + Math.sin(time * 0.23) * 0.05,
        r: 0.46, c: "rgba(255, 138, 101, 0.32)" },
      { x: 0.52 + Math.sin(time * 0.11) * 0.04, y: 0.82 + Math.cos(time * 0.19) * 0.04,
        r: 0.44, c: "rgba(179, 157, 219, 0.18)" }
    ];

    for (const b of blobs) {
      const cx = b.x * W, cy = b.y * H, rad = b.r * Math.max(W, H);
      const g = ectx.createRadialGradient(cx, cy, 0, cx, cy, rad);
      g.addColorStop(0, b.c);
      g.addColorStop(0.55, b.c.replace(/[\d.]+\)$/, "0.07)"));
      g.addColorStop(1, "rgba(0,0,0,0)");
      ectx.fillStyle = g;
      ectx.fillRect(0, 0, W, H);
    }

    // 背景细斜纹，经折射扭曲后提供可见的光学参照
    ectx.save();
    ectx.globalAlpha = 0.11;
    ectx.strokeStyle = "rgba(220, 236, 240, 0.42)";
    ectx.lineWidth = 1;
    for (let x = -H; x < W + H; x += 26) {
      ectx.beginPath();
      ectx.moveTo(x, 0);
      ectx.lineTo(x + H * 0.52, H);
      ectx.stroke();
    }
    ectx.restore();

    // 一条柔和亮带，随移动产生镜面反射变化
    const band = ectx.createLinearGradient(0, 0, W, H);
    band.addColorStop(0, "rgba(255,255,255,0)");
    band.addColorStop(0.42 + Math.sin(time * 0.18) * 0.08, "rgba(255,255,255,0.055)");
    band.addColorStop(1, "rgba(255,255,255,0)");
    ectx.fillStyle = band;
    ectx.fillRect(0, 0, W, H);
  }

  /* 有机闭合轮廓：多频正弦叠加 + 指针附近的液态鼓包 */
  function traceLens(ctx, time, cx, cy, baseR, scale) {
    const steps = 108;
    ctx.beginPath();
    for (let i = 0; i <= steps; i++) {
      const a = (i / steps) * Math.PI * 2;
      const wobble =
        0.052 * Math.sin(3 * a + time * 0.55) +
        0.032 * Math.sin(5 * a - time * 0.38) +
        0.018 * Math.sin(7 * a + time * 0.28);

      // 指针方向的局部隆起
      const px = cx + Math.cos(a) * baseR;
      const py = cy + Math.sin(a) * baseR;
      const mx = pointer.x * W, my = pointer.y * H;
      const dist = Math.hypot(px - mx, py - my);
      const pull = pointer.strength * 0.09 * Math.exp(-(dist * dist) / (2 * 110 * 110));

      const r = baseR * (scale + wobble + pull);
      const x = cx + Math.cos(a) * r;
      const y = cy + Math.sin(a) * r;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.closePath();
  }

  function drawLens(time) {
    lctx.clearRect(0, 0, W, H);
    paintEnvironment(time);

    const cx = W * 0.5;
    const cy = H * 0.5;
    const baseR = Math.min(W, H) * 0.36;
    const scale = 1 + pointer.strength * 0.018;

    // 外圈柔光，制造玻璃厚度对背景的散射
    lctx.save();
    const halo = lctx.createRadialGradient(cx, cy, baseR * 0.55, cx, cy, baseR * 1.55);
    halo.addColorStop(0, "rgba(127, 179, 189, 0.10)");
    halo.addColorStop(0.55, "rgba(255, 138, 101, 0.045)");
    halo.addColorStop(1, "rgba(0,0,0,0)");
    lctx.fillStyle = halo;
    lctx.fillRect(0, 0, W, H);
    lctx.restore();

    // 折射主体：在有机轮廓内按水平切片做位移采样，形成液态扭曲
    lctx.save();
    traceLens(lctx, time, cx, cy, baseR, scale);
    lctx.clip();

    const slices = 34;
    const sh = H / slices;
    for (let i = 0; i < slices; i++) {
      const y = i * sh;
      const norm = (y - cy) / (H * 0.5);
      const shiftX = Math.sin(norm * 3.4 + time * 0.6) * 9 + (pointer.x - 0.5) * 16 * pointer.strength;
      const shiftY = Math.cos(norm * 2.6 - time * 0.45) * 6 + (pointer.y - 0.5) * 12 * pointer.strength;
      lctx.drawImage(
        env,
        0, y * dpr, env.width, Math.ceil(sh * dpr) + 1,
        shiftX, y + shiftY, W, sh + 1
      );
    }

    // 内部景深：中心更通透，边缘压暗显出厚度
    const depth = lctx.createRadialGradient(cx - baseR * 0.18, cy - baseR * 0.22, baseR * 0.1, cx, cy, baseR * 1.15);
    depth.addColorStop(0, "rgba(255,255,255,0.10)");
    depth.addColorStop(0.48, "rgba(255,255,255,0.015)");
    depth.addColorStop(0.85, "rgba(6,12,15,0.24)");
    depth.addColorStop(1, "rgba(4,9,11,0.46)");
    lctx.fillStyle = depth;
    lctx.fillRect(0, 0, W, H);

    // 镜面高光弧（左上主反射）
    const spec = lctx.createRadialGradient(
      cx - baseR * 0.48, cy - baseR * 0.55, 0,
      cx - baseR * 0.48, cy - baseR * 0.55, baseR * 0.78
    );
    spec.addColorStop(0, "rgba(255,255,255,0.34)");
    spec.addColorStop(0.28, "rgba(255,255,255,0.09)");
    spec.addColorStop(1, "rgba(255,255,255,0)");
    lctx.fillStyle = spec;
    lctx.fillRect(0, 0, W, H);

    // 底部次级反射（暖色环境光）
    const bounce = lctx.createRadialGradient(
      cx + baseR * 0.42, cy + baseR * 0.52, 0,
      cx + baseR * 0.42, cy + baseR * 0.52, baseR * 0.62
    );
    bounce.addColorStop(0, "rgba(255, 177, 146, 0.18)");
    bounce.addColorStop(1, "rgba(255, 177, 146, 0)");
    lctx.fillStyle = bounce;
    lctx.fillRect(0, 0, W, H);
    lctx.restore();

    // 边缘色散：三层微偏移描边叠加
    lctx.save();
    lctx.globalCompositeOperation = "lighter";
    const offsets = [
      { dx: -2.2, dy: 0.6, color: "rgba(127, 179, 189, 0.38)", width: 1.5 },
      { dx: 0, dy: 0, color: "rgba(255, 255, 255, 0.34)", width: 1.1 },
      { dx: 2.2, dy: -0.6, color: "rgba(255, 138, 101, 0.34)", width: 1.5 }
    ];
    for (const o of offsets) {
      lctx.save();
      lctx.translate(o.dx, o.dy);
      traceLens(lctx, time, cx, cy, baseR, scale);
      lctx.strokeStyle = o.color;
      lctx.lineWidth = o.width;
      lctx.stroke();
      lctx.restore();
    }
    lctx.restore();

    // 内侧细高光线，强调折射边缘
    lctx.save();
    traceLens(lctx, time, cx, cy, baseR, scale);
    lctx.strokeStyle = "rgba(255,255,255,0.10)";
    lctx.lineWidth = 6;
    lctx.stroke();
    lctx.restore();
  }

  function drawParticles(time) {
    pctx.clearRect(0, 0, PW, PH);
    const lr = lensBox.getBoundingClientRect();
    const lcx = lr.left + lr.width * 0.5;
    const lcy = lr.top + lr.height * 0.5;
    const influence = Math.min(lr.width, lr.height) * 0.48;

    for (const p of particles) {
      if (running && !(reduceMotion.matches || document.body.classList.contains("motion-off"))) {
        p.x += p.vx;
        p.y += p.vy;
        // 透镜附近的轻微绕行
        const dx = p.x - lcx, dy = p.y - lcy;
        const d = Math.hypot(dx, dy);
        if (d < influence && d > 1) {
          const f = (1 - d / influence) * 0.035;
          p.x += (-dy / d) * f;
          p.y += (dx / d) * f;
        }
        if (p.x < -10) p.x = PW + 10;
        if (p.x > PW + 10) p.x = -10;
        if (p.y < -10) p.y = PH + 10;
        if (p.y > PH + 10) p.y = -10;
      }
      const twinkle = 0.72 + 0.28 * Math.sin(time * 0.9 + p.phase);
      pctx.beginPath();
      pctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      pctx.fillStyle = p.warm
        ? "rgba(255, 193, 166, " + (p.a * twinkle).toFixed(3) + ")"
        : "rgba(196, 224, 230, " + (p.a * twinkle).toFixed(3) + ")";
      pctx.fill();
    }
  }

  function frame() {
    if (document.hidden) { rafId = requestAnimationFrame(frame); return; }
    const still = reduceMotion.matches || document.body.classList.contains("motion-off");
    if (!still) t += 0.016;
    pointer.x += (pointer.tx - pointer.x) * 0.08;
    pointer.y += (pointer.ty - pointer.y) * 0.08;
    pointer.strength += ((pointer.active ? 1 : 0) - pointer.strength) * 0.06;

    drawLens(t);
    drawParticles(t);
    if (!still) rafId = requestAnimationFrame(frame);
  }

  function restart() {
    cancelAnimationFrame(rafId);
    frame();
  }

  lensBox.addEventListener("pointermove", function (e) {
    const r = lensBox.getBoundingClientRect();
    pointer.tx = clamp((e.clientX - r.left) / r.width, 0, 1);
    pointer.ty = clamp((e.clientY - r.top) / r.height, 0, 1);
    pointer.active = true;
    if (reduceMotion.matches || document.body.classList.contains("motion-off")) restart();
  });

  lensBox.addEventListener("pointerleave", function () {
    pointer.active = false;
    pointer.tx = 0.5;
    pointer.ty = 0.5;
    if (reduceMotion.matches || document.body.classList.contains("motion-off")) restart();
  });

  // 玻璃面板的镜面高光跟随指针
  document.querySelectorAll(".glass").forEach(function (el) {
    el.addEventListener("pointermove", function (e) {
      const r = el.getBoundingClientRect();
      el.style.setProperty("--mx", (((e.clientX - r.left) / r.width) * 100).toFixed(1) + "%");
      el.style.setProperty("--my", (((e.clientY - r.top) / r.height) * 100).toFixed(1) + "%");
    });
  });

  let resizeTimer = 0;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { resize(); restart(); }, 120);
  });

  reduceMotion.addEventListener("change", restart);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) restart();
  });
  document.addEventListener("motion-toggle", restart);

  resize();
  restart();
})();
