"use strict";
(function () {
  // Anti-bingkai: halaman ini tidak boleh ditampilkan di dalam situs lain (clickjacking). <meta> CSP tidak bisa frame-ancestors.
  var framed = false;
  try { framed = window.top !== window.self; } catch (e) { framed = true; }
  if (framed) {
    document.body.textContent = "AEGIS Zero tidak boleh ditampilkan di dalam bingkai situs lain. Buka langsung di tab sendiri.";
    return;
  }
  var A = window.AEGIS;
  var TT = window.AEGIS_TOTP;
  var $ = function (id) { return document.getElementById(id); };
  var te = new TextEncoder();
  var tdBom = new TextDecoder("utf-8", { ignoreBOM: true });
  var MAXFILE = 16 * 1024 * 1024;
  var mode = "text", fileBytes = null, fileName = "", lastC = "", lastShards = "", openRes = null, openText = "", wipeTimer = null, urls = [];
  var ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  function setStatus(el, cls, msg) { el.className = "status " + cls; el.textContent = msg; }
  function errMsg(e) {
    if (e && e.name === "AegisError") {
      var base = A.MSG[e.code] || e.code;
      return e.message && e.message !== base ? base + " " + e.message : base;
    }
    return "Galat tak terduga: " + (e && e.message ? e.message : e);
  }
  function same(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }
  function tick() { return new Promise(function (r) { setTimeout(r, 40); }); }
  function copy(text, btn) {
    var done = function (ok) {
      var old = btn.getAttribute("data-t") || btn.textContent;
      btn.setAttribute("data-t", old);
      btn.textContent = ok ? "Tersalin ✓" : "Salin manual (tekan lama)";
      setTimeout(function () { btn.textContent = old; }, 1800);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
    else done(false);
  }
  // Nama berkas dari data yang tidak tepercaya: buang pemisah jalur, karakter kontrol, penyamar arah teks (bidi), titik/spasi ujung, nama khusus Windows.
  function safeName(n) {
    n = String(n || "").replace(/[\\\/:*?"<>|\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "_").slice(0, 100);
    n = n.replace(/^[.\s]+/, "_").replace(/[.\s]+$/, "");
    if (/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i.test(n)) n = "_" + n;
    return n || "berkas.bin";
  }
  function download(name, data, type) {
    var u = URL.createObjectURL(new Blob([data], { type: type || "application/octet-stream" }));
    urls.push(u);
    var a = document.createElement("a");
    a.href = u; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(u); }, 60000);
  }
  function fmtSize(n) { return n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB"; }

  // ---------- tab ----------
  var TABS = ["lock", "open", "totp", "about"];
  function showTab(t) {
    TABS.forEach(function (u) {
      $("t-" + u).setAttribute("aria-selected", u === t ? "true" : "false");
      $("p-" + u).hidden = u !== t;
    });
    if (t === "totp") renderTotp();
  }
  TABS.forEach(function (t) { $("t-" + t).addEventListener("click", function () { showTab(t); }); });

  // ---------- uji-diri ----------
  var chip = $("chip");
  chip.addEventListener("click", function () {
    var show = $("selftest").hidden;
    $("selftest").hidden = !show;
    chip.setAttribute("aria-expanded", show ? "true" : "false");
  });
  Promise.all([A.selfTest(), TT.selfTest()]).then(function (parts) {
    var res = parts[0].concat(parts[1]);
    var pass = res.filter(function (r) { return r.ok; }).length;
    var ul = $("selftest");
    res.forEach(function (r) {
      var li = document.createElement("li");
      li.textContent = r.name;
      if (!r.ok) li.className = "x";
      ul.appendChild(li);
    });
    var good = pass === res.length;
    chip.className = "chip " + (good ? "ok" : "bad");
    $("chiptxt").textContent = good ? "Uji-diri lulus (" + pass + "/" + res.length + ")" : "Uji-diri GAGAL (" + pass + "/" + res.length + "): jangan dipakai";
    if (!good) { ul.hidden = false; $("dolock").disabled = true; $("doopen").disabled = true; }
  }, function () {
    chip.className = "chip bad";
    $("chiptxt").textContent = "Uji-diri gagal dijalankan";
    $("dolock").disabled = true; $("doopen").disabled = true;
  });

  // ---------- kunci ----------
  function setMode(m) {
    mode = m;
    $("m-text").setAttribute("aria-pressed", m === "text");
    $("m-file").setAttribute("aria-pressed", m === "file");
    $("in-text").hidden = m !== "text";
    $("in-file").hidden = m !== "file";
  }
  $("m-text").addEventListener("click", function () { setMode("text"); });
  $("m-file").addEventListener("click", function () { setMode("file"); });
  $("file").addEventListener("change", function () {
    var f = this.files && this.files[0];
    fileBytes = null;
    if (!f) return;
    if (f.size > MAXFILE) { setStatus($("lstatus"), "bad", "Berkas terlalu besar (maks 16 MB)."); this.value = ""; return; }
    f.arrayBuffer().then(function (b) { fileBytes = new Uint8Array(b); fileName = f.name; setStatus($("lstatus"), "", fmtSize(f.size) + " siap dikunci."); });
  });
  $("usepass").addEventListener("change", function () { $("passbox").hidden = !this.checked; });
  $("showpass").addEventListener("click", function () {
    var p = $("pass"), show = p.type === "password";
    p.type = show ? "text" : "password";
    this.textContent = show ? "Sembunyikan" : "Tampilkan";
  });
  $("genpass").addEventListener("click", function () {
    var len = parseInt($("plen").value, 10);
    if (len !== 24 && len !== 32 && len !== 40) len = 32;
    var b = new Uint8Array(len), s = "";
    crypto.getRandomValues(b);
    for (var i = 0; i < len; i++) { s += ALPHA.charAt(b[i] & 31); if (i % 4 === 3 && i < len - 1) s += "-"; }
    b.fill(0);
    $("pass").type = "text"; $("pass").value = s;
    $("showpass").textContent = "Sembunyikan";
    $("passhint").textContent = "Sandi acak " + len + " karakter (" + len * 5 + " bit) dibuat. CATAT SEKARANG. Tanpa sandi ini data tidak bisa dibuka.";
  });

  $("dolock").addEventListener("click", async function () {
    var st = $("lstatus"), btn = this;
    $("lresult").hidden = true;
    var k = parseInt($("k").value, 10), n = parseInt($("n").value, 10);
    if (!(k >= 2 && n >= k && n <= 20)) return setStatus(st, "bad", "Isi k dan n dengan benar: 2 ≤ k ≤ n ≤ 20.");
    var content, kind, name = "";
    if (mode === "text") {
      var t = $("txt").value;
      if (!t) return setStatus(st, "bad", "Tulis dulu rahasianya.");
      content = te.encode(t); kind = "text";
    } else {
      if (!fileBytes) return setStatus(st, "bad", "Pilih berkas dulu.");
      content = fileBytes; kind = "file"; name = fileName;
    }
    var pass = "";
    if ($("usepass").checked) {
      pass = $("pass").value;
      if (!pass) return setStatus(st, "bad", "Isi sandi, atau matikan opsi sandi.");
    }
    btn.disabled = true;
    setStatus(st, "busy", pass ? "Mengunci… menurunkan kunci dari sandi (beberapa detik)." : "Mengunci…");
    await tick();
    try {
      var r = await A.lock({ kind: kind, name: name, content: content, k: k, n: n, pass: pass });
      var chk = await A.unlock(r.container, r.shards.slice(n - k), pass);
      if (!same(chk.content, content)) throw new Error("Uji buka otomatis gagal. Jangan pakai hasil ini.");
      lastC = A.containerText(r.container);
      lastShards = r.shards.join("\n") + "\n";
      $("ctext").value = lastC.length > 300000 ? lastC.slice(0, 200) + "… (data besar, pakai tombol Unduh)" : lastC;
      var ul = $("shardlist");
      ul.textContent = "";
      r.shards.forEach(function (s, i) {
        var li = document.createElement("li"), b = document.createElement("b"), c = document.createElement("code"), cp = document.createElement("button");
        b.textContent = "Shard " + (i + 1) + " dari " + n;
        c.textContent = s;
        cp.type = "button"; cp.className = "btn sm"; cp.textContent = "Salin";
        cp.addEventListener("click", function () { copy(s, cp); });
        li.appendChild(b); li.appendChild(c); li.appendChild(cp);
        ul.appendChild(li);
      });
      $("lresult").hidden = false;
      var warn = pass && pass.length < 12 ? " Sandi pendek (<12 karakter) mudah ditebak; pertimbangkan sandi acak." : "";
      setStatus(st, "ok", "Selesai. Butuh " + k + " dari " + n + " shard" + (pass ? " dan sandi" : "") + " untuk membuka." + warn);
    } catch (e) {
      setStatus(st, "bad", errMsg(e));
    } finally { btn.disabled = false; }
  });
  $("ccopy").addEventListener("click", function () { copy(lastC, this); });
  $("cdl").addEventListener("click", function () { download("data.aegis", lastC, "text/plain"); });
  $("sdl").addEventListener("click", function () { download("shard-aegis.txt", lastShards, "text/plain"); });

  // ---------- buka ----------
  function shardList() { return $("shards").value.match(/AEGIS3S:[^ \t\r\n]*/g) || []; }
  function refresh() {
    var sh = shardList(), info = $("cinfo"), need = 0;
    info.textContent = "";
    var t = $("ctext2").value;
    if (t.length > 600000) {
      info.textContent = "Data besar: rinciannya tampil saat dibuka.";
    } else if (t.replace(/[ \t\r\n]+/g, "")) {
      try {
        var i = A.inspect(t);
        need = i.k;
        info.textContent = "Butuh " + i.k + " dari " + i.n + " shard. Sandi: " + (i.hasPass ? "ya" : "tidak") + ".";
      } catch (e) { info.textContent = "Data terkunci belum terbaca: " + errMsg(e); }
    }
    $("scount").textContent = "Shard terbaca: " + sh.length + (need ? " dari " + need + " yang dibutuhkan." : ".");
  }
  $("ctext2").addEventListener("input", refresh);
  $("shards").addEventListener("input", refresh);
  $("cfile").addEventListener("change", function () {
    var f = this.files && this.files[0];
    if (!f) return;
    if (f.size > 30 * 1024 * 1024) { setStatus($("ostatus"), "bad", "Berkas terlalu besar."); return; }
    f.text().then(function (t) { $("ctext2").value = t; refresh(); });
  });
  function clearOpen() {
    openRes = null; openText = "";
    $("otext").textContent = ""; $("oresult").hidden = true;
    $("otext").hidden = $("ofile").hidden = $("ocopy").hidden = $("odl").hidden = $("otwrap").hidden = true;
    pendingList = null;
    if (wipeTimer) { clearTimeout(wipeTimer); wipeTimer = null; }
  }
  $("doopen").addEventListener("click", async function () {
    var st = $("ostatus"), btn = this;
    clearOpen();
    var cont = $("ctext2").value, sh = shardList(), pass = $("pass2").value;
    if (!cont.trim()) return setStatus(st, "bad", "Tempel data terkunci dulu.");
    btn.disabled = true;
    setStatus(st, "busy", "Membuka… (dengan sandi bisa beberapa detik)");
    await tick();
    try {
      var o = await A.unlock(cont, sh, pass);
      openRes = o;
      if (o.kind === "text") {
        openText = tdBom.decode(o.content);
        $("otext").textContent = openText;
        $("otext").hidden = false; $("ocopy").hidden = false;
      } else {
        $("ofile").textContent = "Berkas: " + safeName(o.name) + " (" + fmtSize(o.content.length) + "). Nama disaring; isinya tidak diubah.";
        $("ofile").hidden = false; $("odl").hidden = false;
      }
      $("oresult").hidden = false;
      $("pass2").value = ""; // sandi tidak diperlukan lagi
      setStatus(st, "ok", "Berhasil dibuka.");
      offerTotp(o);
      wipeTimer = setTimeout(function () { clearOpen(); setStatus(st, "", "Hasil dihapus dari layar (5 menit)."); }, 300000);
    } catch (e) {
      setStatus(st, "bad", errMsg(e));
    } finally { btn.disabled = false; }
  });
  $("ocopy").addEventListener("click", function () { copy(openText, this); });
  $("odl").addEventListener("click", function () { if (openRes) download(safeName(openRes.name), openRes.content); });


  // ---------- pengesah ----------
  var accts = [], pendingList = null, totpTimer = null, MAXACCT = 200;
  function fmtCode(c) { var h = Math.ceil(c.length / 2); return c.slice(0, h) + " " + c.slice(h); }
  function nowSec() { return Math.floor(Date.now() / 1000); }
  function totpStatus(cls, msg) { setStatus($("tstatus"), cls, msg); }
  function addAcct(o) {
    if (accts.length >= MAXACCT) { totpStatus("bad", "Terlalu banyak akun (maks " + MAXACCT + ")."); return false; }
    o.ctr = -1; o.code = "";
    accts.push(o);
    renderTotp();
    return true;
  }
  function clearTotp() {
    accts = []; pendingList = null;
    ["turi", "tname", "tsecret"].forEach(function (id) { $(id).value = ""; });
    if (totpTimer) { clearInterval(totpTimer); totpTimer = null; }
    $("tlist").textContent = ""; $("tbar").hidden = true;
    totpStatus("", "");
  }
  function renderTotp() {
    var ul = $("tlist");
    ul.textContent = "";
    $("tbar").hidden = accts.length === 0;
    accts.forEach(function (o, i) {
      var li = document.createElement("li"), nm = document.createElement("div"), cd = document.createElement("button"),
        mt = document.createElement("div"), del = document.createElement("button"), bar = document.createElement("div"), fill = document.createElement("i");
      var shown = o.issuer && o.label.indexOf(o.issuer + ":") === 0 ? o.label.slice(o.issuer.length + 1).replace(/^ +/, "") : o.label;
      nm.className = "tname"; nm.textContent = (o.issuer ? o.issuer + " · " : "") + (shown || "(tanpa nama)");
      cd.type = "button"; cd.className = "tcode"; cd.setAttribute("aria-label", "Salin kode " + (o.label || ""));
      mt.className = "tmeta";
      del.type = "button"; del.className = "btn sm ghost tdel"; del.textContent = "Hapus";
      bar.className = "bar";
      bar.appendChild(fill);
      li.appendChild(nm); li.appendChild(cd); li.appendChild(mt); li.appendChild(del); li.appendChild(bar);
      ul.appendChild(li);
      o.els = { cd: cd, mt: mt, fill: fill };
      o.ctr = -1;
      cd.addEventListener("click", function () { if (o.code) copy(o.code, cd); });
      del.addEventListener("click", function () { accts.splice(accts.indexOf(o), 1); renderTotp(); });
    });
    if (accts.length && !totpTimer) totpTimer = setInterval(tickTotp, 1000);
    if (!accts.length && totpTimer) { clearInterval(totpTimer); totpTimer = null; }
    tickTotp();
  }
  async function tickTotp() {
    if ($("p-totp").hidden) return;
    var t = nowSec();
    for (var i = 0; i < accts.length; i++) {
      var o = accts[i], ctr = Math.floor(t / o.period), left = o.period - (t % o.period);
      if (!o.els) continue;
      if (ctr !== o.ctr) {
        o.ctr = ctr;
        try { o.code = await TT.totp(o, t); } catch (e) { o.code = ""; }
        o.els.cd.textContent = o.code ? fmtCode(o.code) : "galat";
      }
      o.els.mt.textContent = o.algo.replace("SHA", "SHA-") + " · " + o.digits + " digit · " + left + " dtk lagi";
      o.els.fill.style.transform = "scaleX(" + (left / o.period).toFixed(3) + ")";
    }
  }
  $("turiadd").addEventListener("click", function () {
    var u = $("turi").value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
    if (!u) return totpStatus("bad", "Tempel URI otpauth:// dulu.");
    try {
      var o = TT.parseOtpauth(u);
      if (addAcct(o)) { $("turi").value = ""; totpStatus("ok", "Akun ditambahkan."); }
    } catch (e) { totpStatus("bad", "URI ditolak: " + (e && e.message ? e.message : e) + "."); }
  });
  $("tman").addEventListener("click", function () {
    try {
      var o = { label: $("tname").value, issuer: "", algo: $("talgo").value, digits: parseInt($("tdigits").value, 10), period: parseInt($("tperiod").value, 10), secret: TT.base32decode($("tsecret").value) };
      TT.checkParams(o);
      if (addAcct(o)) { $("tname").value = ""; $("tsecret").value = ""; totpStatus("ok", "Akun ditambahkan."); }
    } catch (e) { totpStatus("bad", "Data ditolak: " + (e && e.message ? e.message : e) + "."); }
  });
  $("tgen").addEventListener("click", function () {
    $("tsecret").value = TT.base32encode(TT.randomSecret(64));
    $("talgo").value = "SHA512"; $("tdigits").value = "8";
    totpStatus("", "Rahasia acak 64 byte dibuat dan SHA-512 8 digit dipilih. Tekan Tambah, lalu daftarkan rahasia yang sama di layanan milikmu.");
  });
  $("tclear").addEventListener("click", clearTotp);
  $("tsave").addEventListener("click", function () {
    if (!accts.length) return;
    setMode("text");
    $("txt").value = TT.serializeList(accts);
    showTab("lock");
    setStatus($("lstatus"), "", "Daftar akun sudah masuk ke kolom Rahasia. Atur k dan n (sandi disarankan), tekan Kunci, lalu Bersihkan layar.");
  });
  function offerTotp(o) {
    pendingList = null;
    if (o.kind !== "text") return;
    var list;
    try { list = TT.parseList(tdBom.decode(o.content)); } catch (e) { $("otwrap").hidden = true; return setStatus($("ostatus"), "bad", "Data ini mirip daftar pengesah tetapi rusak."); }
    if (!list || !list.length) return;
    pendingList = list;
    $("ototp").textContent = "Muat " + list.length + " akun ke Pengesah";
    $("otwrap").hidden = false;
  }
  $("ototp").addEventListener("click", function () {
    if (!pendingList) return;
    var n = 0;
    pendingList.forEach(function (o) { if (accts.length < MAXACCT) { o.ctr = -1; o.code = ""; accts.push(o); n++; } });
    pendingList = null;
    $("otwrap").hidden = true;
    totpStatus("ok", n + " akun dimuat.");
    showTab("totp");
  });

  // ---------- bersihkan ----------
  function clearAll() {
    ["txt", "pass", "pass2", "ctext", "ctext2", "shards", "file", "cfile"].forEach(function (id) { $(id).value = ""; });
    fileBytes = null; lastC = ""; lastShards = "";
    $("shardlist").textContent = ""; $("lresult").hidden = true; $("cinfo").textContent = ""; $("scount").textContent = "";
    clearOpen();
    clearTotp();
    urls.forEach(function (u) { URL.revokeObjectURL(u); }); urls = [];
    setStatus($("lstatus"), "", ""); setStatus($("ostatus"), "", "");
  }
  $("lclear").addEventListener("click", clearAll);
  $("oclear").addEventListener("click", function () { $("ctext2").value = ""; $("shards").value = ""; $("pass2").value = ""; $("cfile").value = ""; refresh(); clearOpen(); setStatus($("ostatus"), "", ""); });
  window.addEventListener("pagehide", clearAll);

  // ---------- pembersihan otomatis saat tidak aktif ----------
  var IDLE_MS = 15 * 60 * 1000, lastAct = Date.now();
  ["pointerdown", "keydown", "input", "touchstart", "scroll"].forEach(function (ev) {
    document.addEventListener(ev, function () { lastAct = Date.now(); }, true);
  });
  function idleCheck() {
    if (Date.now() - lastAct > IDLE_MS) {
      clearAll();
      lastAct = Date.now();
      setStatus($("lstatus"), "", "Layar dibersihkan otomatis setelah 15 menit tanpa aktivitas.");
    }
  }
  setInterval(idleCheck, 5000);
  document.addEventListener("visibilitychange", function () { if (!document.hidden) idleCheck(); });

  // ---------- catatan jaringan ----------
  function netNote() { $("online").hidden = !navigator.onLine; }
  window.addEventListener("online", netNote);
  window.addEventListener("offline", netNote);
  netNote();
})();
