'use strict';

/**
 * Новогодняя гирлянда XarWG.
 * Две ряды гирлянд (с провисанием) вдоль верхнего края окна,
 * мигающие разноцветные лампочки с мягким свечением.
 * Включается/выключается из настроек: garland.setEnabled(true|false)
 */
(function () {
  const canvas = document.getElementById('garland');
  const ctx = canvas.getContext('2d');
  const COLORS = ['#ff5252', '#ffd740', '#40c4ff', '#69f0ae', '#ff6ec7', '#ffffff'];
  const H_CSS = 132;

  let enabled = false;
  let raf = null;
  let W = 0;
  let H = 0;
  let dpr = 1;
  let swags = [];
  const t0 = performance.now();

  function qPoint(p0, p1, p2, t) {
    const mt = 1 - t;
    return {
      x: mt * mt * p0.x + 2 * mt * t * p1.x + t * t * p2.x,
      y: mt * mt * p0.y + 2 * mt * t * p1.y + t * t * p2.y,
    };
  }

  function resize() {
    dpr = Math.max(1, window.devicePixelRatio || 1);
    W = canvas.width = Math.round(window.innerWidth * dpr);
    H = canvas.height = Math.round(H_CSS * dpr);
    canvas.style.height = H_CSS + 'px';
  }

  function build() {
    swags = [];
    const rows = [
      { y: 10 * dpr, sag: 42 * dpr, bulbR: 5 * dpr, gap: 36 * dpr },
      { y: 58 * dpr, sag: 30 * dpr, bulbR: 3.6 * dpr, gap: 44 * dpr },
    ];
    for (const row of rows) {
      const swagW = Math.max(180 * dpr, W / Math.max(2, Math.round(window.innerWidth / 320)));
      let x = -swagW * 0.05;
      let i = 0;
      while (x < W) {
        const p0 = { x: x, y: row.y };
        const p2 = { x: x + swagW, y: row.y };
        const p1 = { x: (p0.x + p2.x) / 2, y: row.y + row.sag };
        const bulbs = [];
        const n = Math.max(6, Math.round(swagW / row.gap));
        for (let k = 0; k <= n; k++) {
          const t = k / n;
          const pt = qPoint(p0, p1, p2, t);
          bulbs.push({
            x: pt.x,
            y: pt.y,
            c: COLORS[(i * 3 + k) % COLORS.length],
            ph: Math.random() * Math.PI * 2,
            sp: 1.4 + Math.random() * 1.8,
            r: row.bulbR,
          });
        }
        swags.push({ p0, p1, p2, bulbs });
        x += swagW;
        i++;
      }
    }
  }

  function frame(now) {
    const t = (now - t0) / 1000;
    ctx.clearRect(0, 0, W, H);

    // проволока
    ctx.lineWidth = Math.max(1.2, 1.4 * dpr);
    for (const s of swags) {
      ctx.beginPath();
      ctx.moveTo(s.p0.x, s.p0.y);
      ctx.quadraticCurveTo(s.p1.x, s.p1.y, s.p2.x, s.p2.y);
      ctx.strokeStyle = 'rgba(110, 140, 96, 0.55)';
      ctx.stroke();
    }

    // лампочки
    for (const s of swags) {
      for (const b of s.bulbs) {
        const tw = 0.5 + 0.5 * Math.sin(t * b.sp + b.ph);
        const a = 0.3 + 0.7 * tw;

        // подвес
        ctx.beginPath();
        ctx.moveTo(b.x, b.y);
        ctx.lineTo(b.x, b.y + b.r + 2 * dpr);
        ctx.strokeStyle = 'rgba(110, 140, 96, 0.5)';
        ctx.lineWidth = Math.max(1, dpr);
        ctx.stroke();

        const cy = b.y + b.r + 2 * dpr;
        ctx.save();
        ctx.shadowColor = b.c;
        ctx.shadowBlur = 14 * dpr * a;
        ctx.globalAlpha = a;
        ctx.beginPath();
        ctx.arc(b.x, cy, b.r, 0, Math.PI * 2);
        ctx.fillStyle = b.c;
        ctx.fill();
        // блик
        ctx.globalAlpha = a * 0.9;
        ctx.beginPath();
        ctx.arc(b.x - b.r * 0.3, cy - b.r * 0.3, b.r * 0.35, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(255,255,255,0.85)';
        ctx.fill();
        ctx.restore();
      }
    }

    if (enabled) raf = requestAnimationFrame(frame);
  }

  window.garland = {
    setEnabled(on) {
      if (on === enabled) return;
      enabled = on;
      canvas.style.display = on ? 'block' : 'none';
      if (on) {
        resize();
        build();
        if (!raf) raf = requestAnimationFrame(frame);
      } else if (raf) {
        cancelAnimationFrame(raf);
        raf = null;
      }
    },
    get enabled() {
      return enabled;
    },
  };

  window.addEventListener('resize', () => {
    if (!enabled) return;
    resize();
    build();
  });
})();
