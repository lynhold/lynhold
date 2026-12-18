'use strict';
// 官网的脚本只做五件事：
// 1. 宽度跨过 1120（桌面版和手机版的动态图互换）或改了"减少动态效果"以后，新出现的 CSS 动画会从那一刻重新开始。
//    这时把所有 CSS 动画对齐到同一个起点，断网保护的动态图和下面三张状态卡片保持同一个时钟；
// 2. 设置了"减少动态效果"时，停住页面里 SVG 自带的动画，CSS 管不到它们；
// 3. B 版（/b）首屏背景的字符雨，画在 canvas 上。首屏不在视野里、页面在后台时停下；
//    设置了"减少动态效果"时只画静态的一帧；没有脚本时显示构建时生成的静态密文；
// 4. 桌面版（1120 以上）每一节至少一屏高、内容在中间（这部分是 CSS）。这里定一个全页统一的缩放比例 --z，
//    让最高的那一节正好放进一屏：大屏上整体放大，矮屏上缩小，各节的字一样大。没有脚本时比例是 1；
// 5. 桌面版首屏以下整页的动态背景：一条条隧道横穿屏幕，数据包沿着隧道流动，过了屏幕中线就从明文变成密文。
//    滚动时隧道按远近不同的速度往上移，数据包跟着加速、往回滚时倒流，停下来以后慢慢回到平常的速度。
//    不在视野里、页面在后台时停下；"减少动态效果"时只画静态的一帧；手机版和没有脚本时没有这个背景。
(function () {
  function sync() {
    requestAnimationFrame(function () {
      if (!document.getAnimations || typeof CSSAnimation === 'undefined') return;
      document.getAnimations().forEach(function (a) {
        if (a instanceof CSSAnimation) a.startTime = 0;
      });
    });
  }
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  function smil() {
    Array.prototype.forEach.call(document.querySelectorAll('svg'), function (s) {
      if (!s.pauseAnimations) return;
      if (reduce.matches) { s.pauseAnimations(); s.setCurrentTime(0); } else s.unpauseAnimations();
    });
  }
  smil();
  function watch(m, fn) {
    if (m.addEventListener) m.addEventListener('change', fn);
    else if (m.addListener) m.addListener(fn);
  }
  [window.matchMedia('(min-width: 1120px)'), reduce].forEach(function (m) {
    watch(m, function () { sync(); smil(); });
  });

  // 首屏背景的字符雨（只在 B 版，/b）：每一列有一串字符往下落，最前面的字最亮，后面拖着越来越暗的尾巴。
  // 画在 canvas 上；快慢、密度、亮度在下面几个常量里调。首屏不在视野里或页面在后台时停下；
  // "减少动态效果"时只画静态的一帧；没有脚本时显示页面里构建时生成的静态密文。
  var RAIN_STEP_MS = 70;          // 多久走一步
  var RAIN_DENSITY = 0.75;        // 平均每列同时有几串
  var RAIN_SPEED = [0.25, 0.8];   // 每一步下落几行（每串随机）
  var RAIN_TRAIL = [6, 20];       // 尾巴有几个字（每串随机）
  var RAIN_ALPHA = 0.3;           // 尾巴最亮处的不透明度
  var RAIN_HEAD_ALPHA = 0.6;      // 字头的不透明度
  var RAIN_MUTATE = 0.01;         // 每一步有多少比例的字随机变
  var RAIN_HEAD = '#99F6E4', RAIN_COLOR = '#2DD4BF';
  var RAIN_GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
  var canvas = document.querySelector('.xb-rain');
  var ctx = canvas && canvas.getContext && canvas.getContext('2d');
  if (ctx) {
    var hero = canvas.parentNode;
    var cols = [], drops = [], nRows = 0, colW = 0, rowH = 0, dpr = 1, atlas = null, cw = 0, ch = 0, cssW = 0, cssH = 0;
    var timer = 0, seen = true, fontOk = false;
    var ri = function (n) { return Math.floor(Math.random() * n); };
    var rr = function (a) { return a[0] + Math.random() * (a[1] - a[0]); };
    var drop = function (d, anywhere) {   // 一串字：在哪一列、字头在第几行、多快、多长
      d.col = ri(cols.length);
      d.len = Math.round(rr(RAIN_TRAIL));
      d.speed = rr(RAIN_SPEED);
      d.y = anywhere ? Math.random() * (nRows + d.len) : -Math.random() * nRows * 0.3;
      d.last = -1;
    };
    var setup = function () {
      var r = canvas.getBoundingClientRect();
      cssW = r.width; cssH = r.height;
      if (!cssW || !cssH) return false;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      var fs = Math.round(Math.max(12, Math.min(18, cssW / 110)));
      colW = Math.round(fs * 0.95); rowH = Math.round(fs * 1.2);
      canvas.width = Math.round(cssW * dpr); canvas.height = Math.round(cssH * dpr);
      cw = Math.ceil(colW * dpr); ch = Math.ceil(rowH * dpr);
      // 每个字先画好两份（字头的颜色、尾巴的颜色），之后逐帧只是贴图
      atlas = document.createElement('canvas');
      atlas.width = cw * RAIN_GLYPHS.length; atlas.height = ch * 2;
      var a = atlas.getContext('2d');
      a.font = '400 ' + fs * dpr + 'px ' + (fontOk ? '"JetBrains Mono", ' : '') + 'monospace';
      a.textAlign = 'center'; a.textBaseline = 'middle';
      for (var g = 0; g < RAIN_GLYPHS.length; g++) {
        a.fillStyle = RAIN_HEAD; a.fillText(RAIN_GLYPHS[g], g * cw + cw / 2, ch / 2);
        a.fillStyle = RAIN_COLOR; a.fillText(RAIN_GLYPHS[g], g * cw + cw / 2, ch * 1.5);
      }
      nRows = Math.ceil(cssH / rowH);
      var n = Math.ceil(cssW / colW);
      cols = [];
      for (var i = 0; i < n; i++) {
        var c = [];
        for (var k = 0; k < nRows; k++) c.push(ri(RAIN_GLYPHS.length));
        cols.push(c);
      }
      drops = [];
      for (var j = Math.round(n * RAIN_DENSITY); j > 0; j--) { var d = {}; drop(d, true); drops.push(d); }
      return true;
    };
    var step = function () {
      for (var i = 0; i < drops.length; i++) {
        var d = drops[i];
        d.y += d.speed;
        var head = Math.floor(d.y);
        if (head !== d.last && head >= 0 && head < nRows) { cols[d.col][head] = ri(RAIN_GLYPHS.length); d.last = head; }
        if (d.y - d.len > nRows) drop(d, false);
      }
      for (var m = Math.round(cols.length * nRows * RAIN_MUTATE); m > 0; m--) cols[ri(cols.length)][ri(nRows)] = ri(RAIN_GLYPHS.length);
    };
    var draw = function () {
      ctx.globalAlpha = 1;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      for (var i = 0; i < drops.length; i++) {
        var d = drops[i], c = cols[d.col], head = Math.floor(d.y), x = Math.round(d.col * colW * dpr);
        for (var k = 0; k <= d.len; k++) {
          var row = head - k;
          if (row < 0) break;
          if (row >= nRows) continue;
          var y = Math.round(row * rowH * dpr);
          if (k === 0) { ctx.globalAlpha = RAIN_HEAD_ALPHA; ctx.drawImage(atlas, c[row] * cw, 0, cw, ch, x, y, cw, ch); }
          else {
            ctx.globalAlpha = RAIN_ALPHA * Math.pow(1 - k / (d.len + 1), 1.4);
            ctx.drawImage(atlas, c[row] * cw, ch, cw, ch, x, y, cw, ch);
          }
        }
      }
      ctx.globalAlpha = 1;
    };
    var frame = function () { step(); draw(); };
    var still = function () {   // 静态的一帧
      if (!setup()) return;
      draw();
      hero.classList.add('rain');
    };
    var run = function () {
      var on = drops.length > 0 && seen && !reduce.matches && document.visibilityState !== 'hidden';
      if (on && !timer) timer = setInterval(frame, RAIN_STEP_MS);
      if (!on && timer) { clearInterval(timer); timer = 0; }
    };
    var size = '';
    var resize = function () {
      var r = canvas.getBoundingClientRect(), key = Math.round(r.width) + 'x' + Math.round(r.height) + '@' + window.devicePixelRatio;
      if (key === size) return;
      size = key;
      still();
      run();
    };
    var start = function () {
      resize();
      if (window.ResizeObserver) new ResizeObserver(resize).observe(canvas);
      else window.addEventListener('resize', resize);
      var dprq = function () {   // 窗口拖到另一块屏幕上，像素密度变了也要重画
        var q = window.matchMedia('(resolution: ' + window.devicePixelRatio + 'dppx)');
        watch(q, function () { resize(); dprq(); });
      };
      dprq();
      if (window.IntersectionObserver) {
        new IntersectionObserver(function (es) { seen = es[es.length - 1].isIntersecting; run(); }).observe(hero);
      }
      document.addEventListener('visibilitychange', run);
      watch(reduce, function () { still(); run(); });
    };
    if (document.fonts && document.fonts.load) {
      document.fonts.load('500 16px "JetBrains Mono"').then(function (f) { fontOk = f.length > 0; start(); }, start);
    } else start();
  }

  // 全页的缩放比例：最高的那一节（常见问题按全部收起算，展开时只让它变高）加上下留白正好一屏，
  // 最多放大到 FIT_MAX（和首屏文字的上限一样）、最少缩到 FIT_MIN（再矮就让那一节超出一屏）。
  // 放大时内容的排版宽度不小于 1200，所以放大倍数也不超过"屏幕宽 / 1200"。
  var FIT_MIN = 0.9, FIT_MAX = 1.2, FIT_PAD = 40, FIT_CAP = 1440;   // FIT_PAD 和 CSS 里 .sec 的上下留白一致
  var wide = window.matchMedia('(min-width: 1120px)');
  var root = document.documentElement;
  var secs = Array.prototype.slice.call(document.querySelectorAll('main > .sec, main > .nts'));
  var foot = document.querySelector('.ft');
  var blocks = Array.prototype.slice.call(document.querySelectorAll('main > section, .ft'));
  // 守住读到的位置：每一节的高度跟着屏幕高度变，改窗口大小时浏览器不再替页面保持滚动位置，量尺寸时页面也会暂时变短。
  // 所以平时滚动时记下屏幕顶上是哪一节、滚到了它的几分之几（只在窗口大小没变时记），重新定比例以后按它对回去。
  var spot = null;
  var mark = function () {
    var m = { w: window.innerWidth, h: window.innerHeight, el: null, f: 0 };
    if (window.scrollY > 0) {
      for (var i = 0; i < blocks.length; i++) {
        var r = blocks[i].getBoundingClientRect();
        if (r.bottom > 0 && r.height) { m.el = blocks[i]; m.f = -r.top / r.height; break; }
      }
    }
    return m;
  };
  window.addEventListener('scroll', function () {
    if (!spot || (spot.w === window.innerWidth && spot.h === window.innerHeight)) spot = mark();
  }, { passive: true });
  var fit = function () {
    var m = spot;
    scale();
    if (m) {
      var d = -window.scrollY;
      if (m.el) { var r = m.el.getBoundingClientRect(); d = r.top + m.f * r.height; }
      if (Math.abs(d) >= 1) window.scrollTo(0, window.scrollY + d);
    }
    spot = mark();
  };
  var scale = function () {
    if (!wide.matches || !secs.length) { root.style.removeProperty('--z'); root.style.removeProperty('--fh'); return; }
    var vh = Math.min(window.innerHeight, FIT_CAP), fh = foot ? foot.offsetHeight : 0;
    var zMax = Math.min(FIT_MAX, Math.max(1, root.clientWidth / 1200));
    var room = function (s) { return vh - 2 * FIT_PAD - (s.classList.contains('nts') ? fh : 0); };
    var counted = secs.filter(function (s) { return s.id !== 'faq'; });
    var z = 1;
    root.classList.add('fitting');   // 量的时候每一节只有内容那么高
    for (var pass = 0; pass < 4; pass++) {
      root.style.setProperty('--z', String(z));
      var k = Infinity;
      counted.forEach(function (s) { k = Math.min(k, room(s) / (s.offsetHeight - 2 * FIT_PAD)); });
      var nz = Math.max(FIT_MIN, Math.min(zMax, z * k));
      if (Math.abs(nz - z) < 0.004) break;
      z = nz;
    }
    root.classList.remove('fitting');
    root.style.setProperty('--z', z.toFixed(3));
    root.style.setProperty('--fh', fh + 'px');
  };
  var queued = false;
  var refit = function () {
    if (queued) return;
    queued = true;
    requestAnimationFrame(function () { queued = false; fit(); });
  };
  var jump = function () {   // 带着 #锚点打开时，浏览器在定比例以前就滚过去了，定好以后再对一次
    var t = location.hash && document.getElementById(location.hash.slice(1));
    if (t && wide.matches) t.scrollIntoView();
  };
  fit();
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { fit(); jump(); });
  else jump();
  window.addEventListener('resize', refit);
  watch(wide, refit);

  // 首屏以下的动态背景。画布贴住屏幕（CSS 的 .fx），每帧按滚动重画。
  // 隧道本身不画，只画在上面跑的数据包：一串等宽字，后面拖一条尾巴，速度越快尾巴越长。
  // 数据包的字一过屏幕中线就逐个变成密文（倒流时反过来变回明文），中线本身画得很淡。
  // 压在各节正文后面的数据包更淡，空白处的亮一些。亮度、密度、快慢都在下面几个常量里调。
  var FX_GAP = 52;               // 隧道之间平均隔多少像素（乘全页比例）
  var FX_PER_LANE = [1, 2];      // 每 1500 像素宽的隧道上同时有几个数据包
  var FX_IDLE = 16;              // 不滚动时最近一层每秒走多少像素
  var FX_GAIN = 0.55;            // 滚动速度（像素/秒）换成水平速度的倍数，往上滚时倒流
  var FX_RISE_MS = 220, FX_FALL_MS = 1000;   // 加速、减速时向目标速度靠拢的快慢（时间常数）
  var FX_PARALLAX = 0.3;         // 最近一层随滚动上移的比例，远的按远近递减
  var FX_ALPHA = 0.28;           // 空白处最近一层数据包的不透明度
  var FX_BOOST = 0.4;            // 滚得快时最多再亮这么多（比例）
  var FX_BEHIND = 0.16;          // 压在正文后面时再乘的系数
  var FX_TRAIL = [24, 300];      // 尾巴长度的范围（像素）
  var FX_TRAIL_S = 0.22;         // 尾巴长度 = 速度（像素/秒）× 这个秒数
  var FX_LINE_ALPHA = 0.1;       // 中线的不透明度（正文后面不画）
  var FX_GLOW = 1.2;             // 数据包穿过中线时那一段中线亮起来，比数据包本身亮多少倍
  var FX_GLOW_MS = 500;          // 离开中线后多久暗下去
  var FX_FONT = 14;              // 最近一层的字号（乘全页比例）
  var FX_PLAIN = '#6B7280', FX_CIPHER = '#0F766E';
  var FX_WORDS = ['bank.example', 'home → clinic', 'flu symptoms', 'stream.example', 'voice chat', 'GET /inbox',
    'POST /login', 'mail.example', 'maps → home', 'photos.zip', 'news.example', 'chat.example', 'dns: shop.example'];
  var fxBox = document.querySelector('.fx');
  var fxC = fxBox && fxBox.querySelector('canvas');
  var fx = fxC && fxC.getContext && fxC.getContext('2d');
  if (fx) (function () {
    var HEX = '0123456789abcdef';
    var walls = Array.prototype.slice.call(document.querySelectorAll('main > .sec, main > .nts'));
    var W = 0, H = 0, dpr = 1, z = 1, key = '', lanes = [], fontOk = false;
    var raf = 0, seen = false, last = 0, lastY = 0, sv = 0, flow = FX_IDLE;
    var rnd = function (a, b) { return a + Math.random() * (b - a); };
    var font = function (px) { return '400 ' + px + 'px ' + (fontOk ? '"JetBrains Mono", ' : '') + 'ui-monospace, monospace'; };
    var word = function (k) {   // 一个数据包：明文，和同样长的密文（四个字一组）
      var p = FX_WORDS[Math.floor(Math.random() * FX_WORDS.length)], c = '';
      for (var i = 0; i < p.length; i++) c += i % 5 === 4 ? ' ' : HEX[Math.floor(Math.random() * 16)];
      k.p = p; k.c = c;
    };
    var setup = function () {
      var r = fxC.getBoundingClientRect();
      W = r.width; H = r.height;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      z = parseFloat(root.style.getPropertyValue('--z')) || 1;
      key = Math.round(W) + 'x' + Math.round(H) + '@' + dpr + '/' + z;
      fxC.width = Math.round(W * dpr); fxC.height = Math.round(H * dpr);
      lanes = [];
      if (!W || !H) return;
      var gap = FX_GAP * z, span = H + 2 * gap, n = Math.ceil(span / gap);
      for (var i = 0; i < n; i++) {
        var d = [0.45, 0.7, 1][Math.floor(Math.random() * 3)];   // 远近三层
        var px = Math.round(FX_FONT * z * (0.74 + 0.26 * d) * 2) / 2;
        fx.font = font(px);
        var L = { y0: i * gap + rnd(-0.3, 0.3) * gap, d: d, px: px, cw: fx.measureText('0').width,
          spd: (0.5 + 0.5 * d) * rnd(0.85, 1.15), ks: [] };
        var m = Math.max(1, Math.round(rnd(FX_PER_LANE[0], FX_PER_LANE[1]) * W / 1500));
        for (var j = 0; j < m; j++) { var k = { glow: 0 }; word(k); k.x = (j + rnd(0.1, 0.7)) / m * W * 1.2 - W * 0.2; L.ks.push(k); }
        lanes.push(L);
      }
    };
    var smooth = function (a, b, v) { var t = Math.max(0, Math.min(1, (v - a) / (b - a))); return t * t * (3 - 2 * t); };
    var near = function (x, y, rs) {   // 离最近一块正文有多远
      var best = 1e9;
      for (var i = 0; i < rs.length; i++) {
        var r = rs[i], dx = Math.max(r.left - x, 0, x - r.right), dy = Math.max(r.top - y, 0, y - r.bottom);
        best = Math.min(best, Math.max(dx, dy));
      }
      return best;
    };
    // 正文在画布上的位置：各节内容里的每一块（标题、图、卡片……），块和块之间的空白算空白。
    // 不直接问缩放过的内容在哪：Safari 给的坐标没换算缩放。改用每一节（本身不缩放）的位置，
    // 加上内容在节里居中的位置和每一块的偏移（都乘全页比例）
    var boxes = function (top) {
      var rs = [];
      walls.forEach(function (s) {
        var sr = s.getBoundingClientRect();
        if (sr.bottom <= top || sr.top >= top + H) return;
        var w = s.firstElementChild, ww = w.offsetWidth * z, wh = w.offsetHeight * z;
        var wl = sr.left + (sr.width - ww) / 2, wt = sr.top - top + (sr.height - wh) / 2;
        for (var c = w.firstElementChild; c; c = c.nextElementSibling) {
          var t = wt + c.offsetTop * z, b = t + c.offsetHeight * z;
          if (b > 0 && t < H) rs.push({ left: wl + c.offsetLeft * z, right: wl + (c.offsetLeft + c.offsetWidth) * z, top: t, bottom: b });
        }
      });
      return rs;
    };
    var draw = function (dt, scrollY, top) {
      var mid = W / 2, gap = FX_GAP * z, span = H + 2 * gap, rs = boxes(top);
      fx.setTransform(dpr, 0, 0, dpr, 0, 0);
      fx.clearRect(0, 0, W, H);
      // 中线：空白处稍亮，正文后面更淡
      fx.fillStyle = FX_CIPHER;
      fx.globalAlpha = FX_LINE_ALPHA;
      var y0 = 0;
      rs.filter(function (r) { return r.left <= mid && r.right >= mid; }).sort(function (a, b) { return a.top - b.top; }).forEach(function (r) {
        if (r.top > y0) fx.fillRect(Math.round(mid), y0, 1, r.top - y0);
        y0 = Math.max(y0, r.bottom);
      });
      if (y0 < H) fx.fillRect(Math.round(mid), y0, 1, H - y0);
      fx.textBaseline = 'middle';
      var tail = Math.max(FX_TRAIL[0], Math.min(FX_TRAIL[1], Math.abs(flow) * FX_TRAIL_S));
      var boost = 1 + FX_BOOST * Math.min(1, Math.max(0, Math.abs(flow) - FX_IDLE) / 900);
      lanes.forEach(function (L) { L.y = ((L.y0 - scrollY * FX_PARALLAX * L.d) % span + span) % span - gap; });
      for (var i = 0; i < lanes.length; i++) {
        var L = lanes[i], v = flow * L.spd, dir = v >= 0 ? 1 : -1, y = L.y;
        // 远近不同的隧道滚到同一高度时，远的那条让开（变淡），字不叠在一起
        var clear = 1;
        for (var o = 0; o < lanes.length; o++) {
          var M = lanes[o];
          if (M.d > L.d || (M.d === L.d && o < i)) clear = Math.min(clear, smooth(L.px * 0.8, L.px * 1.9, Math.abs(M.y - y)));
        }
        if (y < -gap / 2 || y > H + gap / 2) {   // 屏幕外的隧道只挪数据包
          for (var q = 0; q < L.ks.length; q++) L.ks[q].x += v * dt;
        }
        fx.font = font(L.px);
        var tl = tail * (0.6 + 0.4 * L.d);
        for (var j = 0; j < L.ks.length; j++) {
          var k = L.ks[j], w = k.p.length * L.cw;
          if (!(y < -gap / 2 || y > H + gap / 2)) k.x += v * dt;
          // 跑出屏幕的数据包换一个词，从另一边接在这条隧道最后一个包的后面进来
          if (dir > 0 && k.x > W + tl) { word(k); var lo = W; L.ks.forEach(function (o) { if (o !== k) lo = Math.min(lo, o.x); }); k.x = Math.min(-tl, lo - tl) - w - rnd(0, W * 0.5); }
          if (dir < 0 && k.x + w < -tl) { word(k); var hi = 0; L.ks.forEach(function (o) { if (o !== k) hi = Math.max(hi, o.x + o.p.length * L.cw); }); k.x = Math.max(W + tl, hi + tl) + rnd(0, W * 0.5); w = k.p.length * L.cw; }
          if (k.x > W + tl || k.x + w < -tl) continue;
          var a = Math.min(1, FX_ALPHA * boost) * (0.4 + 0.6 * L.d) * smooth(0, 48, y) * smooth(0, 48, H - y) * clear;
          var cut = Math.max(0, Math.min(k.p.length, Math.ceil((mid - k.x) / L.cw)));   // 中线左边几个字还是明文
          // 正穿过中线时，那一段中线亮起来；离开以后慢慢暗下去
          var open = near(mid, y, rs) > 6;
          k.glow = cut > 0 && cut < k.p.length ? 1 : Math.max(0, k.glow - dt * 1000 / FX_GLOW_MS);
          if (k.glow > 0 && open && a > 0.004) {
            var gh = L.px * 2.4, gg = fx.createLinearGradient(0, y - gh, 0, y + gh);
            gg.addColorStop(0, FX_CIPHER + '00'); gg.addColorStop(0.5, FX_CIPHER); gg.addColorStop(1, FX_CIPHER + '00');
            fx.globalAlpha = Math.min(1, a * FX_GLOW) * k.glow; fx.fillStyle = gg;
            fx.fillRect(Math.round(mid) - 1, y - gh, 3, gh * 2);
          }
          a *= FX_BEHIND + (1 - FX_BEHIND) * smooth(0, 40, near(k.x + w / 2, y, rs));
          if (a < 0.004) continue;
          // 尾巴
          var t0 = dir > 0 ? k.x - 4 : k.x + w + 4, t1 = t0 - dir * tl;
          var g = fx.createLinearGradient(t1, 0, t0, 0), col = (dir > 0 ? cut > 0 : cut === k.p.length) ? FX_PLAIN : FX_CIPHER;
          g.addColorStop(0, col + '00'); g.addColorStop(1, col);
          fx.globalAlpha = a * 0.7; fx.fillStyle = g;
          fx.fillRect(Math.min(t0, t1), Math.round(y) - 0.5, Math.abs(t1 - t0), 1);
          fx.globalAlpha = a;
          if (cut > 0) { fx.fillStyle = FX_PLAIN; fx.fillText(k.p.slice(0, cut), k.x, y); }
          if (cut < k.p.length) {
            var ct = k.c.slice(cut);
            if (cut > 0) ct = HEX[Math.floor(Math.random() * 16)] + ct.slice(1);   // 正在中线上的那个字还在乱跳
            fx.fillStyle = FX_CIPHER; fx.fillText(ct, k.x + cut * L.cw, y);
          }
        }
      }
      fx.globalAlpha = 1;
    };
    var frame = function (now) {
      raf = 0;
      var dt = last ? Math.min(0.05, (now - last) / 1000) : 0;
      last = now;
      var y = window.scrollY, dy = y - lastY;
      lastY = y;
      if (Math.abs(dy) > H) dy = 0;   // 点导航一下跳过去的不算
      if (dt > 0) {
        sv += (dy / dt - sv) * (1 - Math.exp(-dt / 0.08));
        var target = FX_IDLE + FX_GAIN * sv;
        var tau = (Math.abs(target) > Math.abs(flow) ? FX_RISE_MS : FX_FALL_MS) / 1000;
        flow += (target - flow) * (1 - Math.exp(-dt / tau));
      }
      var r = fxC.getBoundingClientRect();
      if (Math.round(r.width) + 'x' + Math.round(r.height) + '@' + Math.min(window.devicePixelRatio || 1, 2) + '/' + (parseFloat(root.style.getPropertyValue('--z')) || 1) !== key) setup();
      draw(dt, y, r.top);
      run();
    };
    var run = function () {
      var on = seen && wide.matches && !reduce.matches && document.visibilityState !== 'hidden';
      if (on && !raf) raf = requestAnimationFrame(frame);
      if (!on && raf) { cancelAnimationFrame(raf); raf = 0; }
      if (!on) last = 0;
    };
    var still = function () {   // "减少动态效果"时：静态的一帧，不随滚动变
      if (!wide.matches) return;
      setup(); flow = FX_IDLE; sv = 0;
      draw(0, 0, fxC.getBoundingClientRect().top);
    };
    var start = function () {
      lastY = window.scrollY;
      setup();
      if (reduce.matches) still();
      if (window.IntersectionObserver) {
        // 首屏正好一屏高时画布贴着屏幕底边，"挨着"也算看得见，所以把屏幕的范围收进 1 像素
        new IntersectionObserver(function (es) { seen = es[es.length - 1].isIntersecting; run(); }, { rootMargin: '-1px' }).observe(fxBox);
      } else seen = true;
      run();
      document.addEventListener('visibilitychange', run);
      watch(reduce, function () { if (reduce.matches) still(); run(); });
      watch(wide, function () { if (wide.matches && reduce.matches) still(); run(); });
      window.addEventListener('resize', function () { if (reduce.matches) requestAnimationFrame(still); });
    };
    if (document.fonts && document.fonts.load) {
      document.fonts.load('400 14px "JetBrains Mono"').then(function (f) { fontOk = f.length > 0; start(); }, start);
    } else start();
  })();
})();
