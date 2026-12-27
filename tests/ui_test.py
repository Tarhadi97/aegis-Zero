"""Uji halaman Vault di Chromium (390 px, seperti ponsel). Jalankan: python3 tests/ui_test.py [dist/index.html]"""
import base64, hashlib, hmac, json, os, re, struct, sys, tempfile, time
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "dist", "index.html"))
SHOT = os.environ.get("SHOT")
fails, total = [], 0

def py_totp(secret, algo, digits, period, unix):
    # Implementasi pembanding di Python (pustaka standar), terpisah dari JavaScript dan Rust.
    m = hmac.new(secret, struct.pack(">Q", unix // period), getattr(hashlib, algo.lower())).digest()
    o = m[-1] & 15
    return str((struct.unpack(">I", m[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)

def b32(b):
    return base64.b32encode(b).decode().rstrip("=")

def wait(page, expr, timeout=60000):
    # CSP halaman melarang eval, jadi polling lewat CDP (bukan wait_for_function).
    end = time.time() + timeout / 1000
    while time.time() < end:
        if page.evaluate('() => ' + expr):
            return
        time.sleep(0.1)
    raise TimeoutError(expr)

def check(name, ok, extra=""):
    global total
    total += 1
    print(("LULUS  " if ok else "GAGAL  ") + name + (("  | " + str(extra)) if (extra and not ok) else ""))
    if not ok:
        fails.append(name)

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 390, "height": 844}, accept_downloads=True, device_scale_factor=1)
    page = ctx.new_page()
    errors, csp, requests, dialogs = [], [], [], []
    page.on("console", lambda m: errors.append(m.text) if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda r: requests.append(r.url))
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    page.add_init_script("(function(o){Date.now=function(){return window.__NOW!==undefined?window.__NOW:o.call(Date)}})(Date.now);")
    page.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP:' + e.violatedDirective + ' ' + e.blockedURI));")
    page.goto("file://" + PAGE)

    wait(page, "document.getElementById('chip').classList.contains('ok') || document.getElementById('chip').classList.contains('bad')")
    chip = page.inner_text("#chiptxt")
    check("uji-diri lulus di peramban", page.eval_on_selector("#chip", "e => e.classList.contains('ok')"), chip)
    page.click("#chip")
    check("daftar uji-diri bisa dibuka", page.locator("#selftest li").count() >= 9)
    check("tidak ada geser ke samping di 390 px", page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))

    def lock_text(text, k=3, n=5):
        page.click("#t-lock")
        page.click("#m-text")
        page.fill("#txt", text); page.fill("#k", str(k)); page.fill("#n", str(n))
        page.click("#dolock")
        wait(page, "!document.getElementById('lresult').hidden || document.getElementById('lstatus').classList.contains('bad')", 60000)

    secret = "rahasia ünïcode 日本 🙂\nbaris dua"
    lock_text(secret)
    check("kunci teks tanpa sandi berhasil", page.is_visible("#lresult"), page.inner_text("#lstatus"))
    container = page.input_value("#ctext")
    shards = page.locator("#shardlist code").all_inner_texts()
    check("5 shard dan wadah berawalan AEGIS3:", len(shards) == 5 and container.startswith("AEGIS3:") and all(s.startswith("AEGIS3S:3:") for s in shards))
    if SHOT:
        page.screenshot(path=os.path.join(SHOT, "lock.png"), full_page=True)

    def open_with(cont, shs, pw=""):
        page.click("#t-open")
        page.fill("#ctext2", cont); page.fill("#shards", "\n".join(shs)); page.fill("#pass2", pw)
        page.click("#doopen")
        wait(page, "document.getElementById('ostatus').classList.contains('ok') || document.getElementById('ostatus').classList.contains('bad')", 60000)
        return page.inner_text("#ostatus")

    st = open_with(container, [shards[4], shards[1], shards[2]])
    check("buka dengan 3 shard (urutan acak)", "Berhasil" in st and page.evaluate("document.getElementById('otext').textContent") == secret, st)
    check("hitung shard dan info terbaca", "3 dari 3" in page.inner_text("#scount") or "3 dari" in page.inner_text("#scount"), page.inner_text("#scount"))
    check("info wadah tampil", "Butuh 3 dari 5" in page.inner_text("#cinfo"), page.inner_text("#cinfo"))
    st = open_with(container, shards[:2])
    check("2 shard ditolak dengan pesan jelas", "kurang" in st.lower() and "3" in st, st)
    bad = shards[0][:-3] + ("000" if not shards[0].endswith("000") else "111")
    st = open_with(container, [bad, shards[1], shards[2]])
    check("shard salah ketik ditolak", "Shard rusak" in st, st)
    st = open_with(container[:-4] + ("AAAA" if not container.endswith("AAAA") else "BBBB"), shards[:3])
    check("data diubah ditolak", "Gagal membuka" in st or "Format" in st, st)

    # XSS
    xss = '<img src=x onerror=alert(1)><script>alert(2)</script>'
    lock_text(xss, 2, 3)
    c2 = page.input_value("#ctext"); s2 = page.locator("#shardlist code").all_inner_texts()
    st = open_with(c2, s2[:2])
    check("XSS ditampilkan sebagai teks, bukan dijalankan", page.evaluate("document.getElementById('otext').textContent") == xss and page.locator("#otext img, #otext script").count() == 0 and not dialogs, dialogs)

    # sandi
    page.click("#t-lock"); page.click("#m-text")
    page.fill("#txt", "dengan sandi"); page.fill("#k", "2"); page.fill("#n", "3")
    page.check("#usepass"); page.click("#genpass")
    pw = page.input_value("#pass")
    check("sandi acak bawaan 32 karakter (160 bit) berpola", re.fullmatch(r"[A-Z2-9]{4}(-[A-Z2-9]{4}){7}", pw) is not None and "160 bit" in page.inner_text("#passhint"), pw)
    page.select_option("#plen", "40"); page.click("#genpass"); pw40 = page.input_value("#pass")
    page.select_option("#plen", "24"); page.click("#genpass"); pw24 = page.input_value("#pass")
    check("pilihan panjang sandi acak 24 dan 40 karakter, dan tiap kali berbeda", re.fullmatch(r"[A-Z2-9]{4}(-[A-Z2-9]{4}){9}", pw40) is not None and re.fullmatch(r"[A-Z2-9]{4}(-[A-Z2-9]{4}){5}", pw24) is not None and len({pw, pw40, pw24}) == 3)
    page.select_option("#plen", "32"); page.fill("#pass", pw)
    page.click("#dolock")
    wait(page, "!document.getElementById('lresult').hidden || document.getElementById('lstatus').classList.contains('bad')", 90000)
    c3 = page.input_value("#ctext"); s3 = page.locator("#shardlist code").all_inner_texts()
    check("kunci dengan sandi berhasil", page.is_visible("#lresult"), page.inner_text("#lstatus"))
    check("info wadah: sandi ya", "Sandi: ya" in (open_with(c3, s3[:2], pw) and page.inner_text("#cinfo")), page.inner_text("#cinfo"))
    st = open_with(c3, s3[:2], "salah")
    check("sandi salah ditolak", "Gagal membuka" in st, st)
    st = open_with(c3, s3[:2], "")
    check("sandi kosong diminta", "perlu sandi" in st.lower(), st)
    st = open_with(c3, s3[1:], pw)
    check("sandi benar membuka (shard 2 dan 3)", "Berhasil" in st and page.evaluate("document.getElementById('otext').textContent") == "dengan sandi", st)
    check("sandi dikosongkan dari kolom setelah berhasil dibuka", page.input_value("#pass2") == "")

    # berkas + unduh
    data = bytes((i * 131 + 7) % 256 for i in range(120_000))
    with tempfile.TemporaryDirectory() as d:
        fp = os.path.join(d, "uji ü.bin"); open(fp, "wb").write(data)
        page.click("#t-lock"); page.click("#m-file"); page.set_input_files("#file", fp)
        page.fill("#k", "2"); page.fill("#n", "3"); page.uncheck("#usepass")
        wait(page, "document.getElementById('lstatus').textContent.includes('siap')")
        page.click("#dolock")
        wait(page, "!document.getElementById('lresult').hidden || document.getElementById('lstatus').classList.contains('bad')", 60000)
        check("kunci berkas 120 KB berhasil", page.is_visible("#lresult"), page.inner_text("#lstatus"))
        with page.expect_download() as dl:
            page.click("#cdl")
        cpath = os.path.join(d, "data.aegis"); dl.value.save_as(cpath)
        ctext = open(cpath).read()
        check("unduh .aegis berisi wadah", ctext == page.input_value("#ctext") and ctext.startswith("AEGIS3:"))
        with page.expect_download() as dl2:
            page.click("#sdl")
        spath = os.path.join(d, "s.txt"); dl2.value.save_as(spath)
        shl = open(spath).read().split()
        check("unduh shard berisi 3 shard", len(shl) == 3 and all(s.startswith("AEGIS3S:") for s in shl))
        page.click("#t-open")
        page.fill("#ctext2", ""); page.fill("#shards", "")
        page.set_input_files("#cfile", cpath)
        wait(page, "document.getElementById('ctext2').value.length > 100")
        page.fill("#shards", " ".join(shl[1:]))
        page.fill("#pass2", "")
        page.click("#doopen")
        wait(page, "document.getElementById('ostatus').classList.contains('ok') || document.getElementById('ostatus').classList.contains('bad')", 60000)
        check("buka berkas dari .aegis", "Berhasil" in page.inner_text("#ostatus") and page.is_visible("#odl"), page.inner_text("#ostatus"))
        with page.expect_download() as dl3:
            page.click("#odl")
        opath = os.path.join(d, "out.bin"); dl3.value.save_as(opath)
        check("unduhan berkas identik byte demi byte, nama aman", open(opath, "rb").read() == data and dl3.value.suggested_filename == "uji ü.bin", dl3.value.suggested_filename)

    # nama berkas jahat: penyamar arah teks (bidi), pemisah jalur, nama khusus Windows
    page.click("#t-lock"); page.click("#m-file")
    page.set_input_files("#file", files=[{"name": "foto\u202Egpj.exe", "mimeType": "application/octet-stream", "buffer": b"isi uji"}])
    page.fill("#k", "2"); page.fill("#n", "3"); page.uncheck("#usepass")
    wait(page, "document.getElementById('lstatus').textContent.includes('siap')")
    page.click("#dolock")
    wait(page, "!document.getElementById('lresult').hidden || document.getElementById('lstatus').classList.contains('bad')", 60000)
    cb = page.input_value("#ctext"); sb = page.locator("#shardlist code").all_inner_texts()
    st = open_with(cb, sb[:2])
    with page.expect_download() as dlb:
        page.click("#odl")
    check("nama berkas dengan karakter bidi disaring di layar dan di unduhan", "\u202e" not in page.inner_text("#ofile") and "\u202e" not in dlb.value.suggested_filename and dlb.value.suggested_filename == "foto_gpj.exe", (dlb.value.suggested_filename, page.inner_text("#ofile")))

    # ---------- Pengesah ----------
    def codes():
        return [t.replace(" ", "") for t in page.locator("#tlist .tcode").all_inner_texts()]
    def set_now(sec):
        page.evaluate("s => { window.__NOW = s * 1000; }", sec)
    def add_uri(uri):
        page.fill("#turi", uri); page.click("#turiadd")
    set_now(59)
    page.click("#t-totp")
    check("tab Pengesah terbuka dan kosong", page.is_visible("#p-totp") and page.locator("#tlist li").count() == 0 and not page.is_visible("#tbar"))
    s1, s256, s512 = b"12345678901234567890", b"12345678901234567890123456789012", b"1234567890123456789012345678901234567890123456789012345678901234"
    add_uri("otpauth://totp/Contoh%%3Aalice@mail.com?secret=%s&issuer=Contoh&digits=8" % b32(s1))
    add_uri("otpauth://totp/dua?secret=%s&algorithm=SHA256&digits=8" % b32(s256))
    add_uri("otpauth://totp/tiga?secret=%s&algorithm=SHA512&digits=8" % b32(s512))
    wait(page, "document.querySelectorAll('#tlist .tcode').length === 3 && ![...document.querySelectorAll('#tlist .tcode')].some(e => !e.textContent)")
    check("vektor resmi RFC 6238 (t=59) tampil benar untuk SHA-1, SHA-256, SHA-512", codes() == ["94287082", "46119246", "90693936"], codes())
    check("nama, penerbit dan format kode (4 4) tampil", "Contoh · alice@mail.com" in page.inner_text("#tlist li:first-child .tname") and page.locator("#tlist .tcode").first.inner_text() == "9428 7082", page.inner_text("#tlist li:first-child .tname"))
    check("hitung mundur dan bilah muncul", "1 dtk lagi" in page.inner_text("#tlist li:first-child .tmeta") and page.evaluate("document.querySelector('#tlist .bar i').style.transform") == "scaleX(0.033)", page.inner_text("#tlist li:first-child .tmeta"))
    set_now(1111111109)
    wait(page, "document.querySelector('#tlist .tcode').textContent === '0708 1804'")
    check("kode berganti saat waktu maju (t=1111111109)", codes() == ["07081804", "68084774", "25091201"], codes())
    page.click("#p-totp summary")
    page.fill("#tname", "<img src=x onerror=alert(1)>"); page.fill("#tsecret", b32(b"abcdefghij")); page.select_option("#talgo", "SHA512"); page.select_option("#tdigits", "7"); page.fill("#tperiod", "45")
    page.click("#tman")
    wait(page, "document.querySelectorAll('#tlist .tcode').length === 4 && !!document.querySelectorAll('#tlist .tcode')[3].textContent")
    want = py_totp(b"abcdefghij", "SHA512", 7, 45, 1111111109)
    check("akun manual cocok dengan pembanding Python (SHA-512, 7 digit, 45 dtk)", codes()[3] == want, (codes()[3], want))
    check("nama berisi HTML ditampilkan sebagai teks", page.locator("#tlist img").count() == 0 and "<img" in page.inner_text("#tlist li:nth-child(4) .tname") and not dialogs)
    for bad, why in [("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5", "MD5"), ("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "hotp"), ("otpauth://totp/x?secret=JBSWY3DPE", "pendek"), ("https://example.com", "bukan otpauth")]:
        add_uri(bad)
        check("URI ditolak: " + why, "ditolak" in page.inner_text("#tstatus") and page.locator("#tlist li").count() == 4, page.inner_text("#tstatus"))
    page.click("#tgen")
    check("rahasia acak: 103 karakter base32, SHA-512 dan 8 digit terpilih", re.fullmatch(r"[A-Z2-7]{103}", page.input_value("#tsecret")) is not None and page.input_value("#talgo") == "SHA512" and page.input_value("#tdigits") == "8", page.input_value("#tsecret"))
    page.fill("#tsecret", "bukan base32!"); page.click("#tman")
    check("rahasia manual salah ditolak", "ditolak" in page.inner_text("#tstatus") and page.locator("#tlist li").count() == 4)
    page.locator("#tlist li:nth-child(4) .tdel").click()
    check("tombol Hapus menghapus satu akun", page.locator("#tlist li").count() == 3)
    check("tab Pengesah tidak membuat halaman melebar di 390 px", page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
    if SHOT:
        page.screenshot(path=os.path.join(SHOT, "totp.png"), full_page=True)
    # simpan sebagai data terkunci, hapus dari layar, buka lagi, muat kembali
    page.click("#tsave")
    saved = json.loads(page.input_value("#txt"))
    check("Simpan: daftar JSON 3 akun masuk ke tab Kunci dengan format versi 1", page.is_visible("#p-lock") and saved["aegis"] == "totp-list" and saved["v"] == 1 and len(saved["accounts"]) == 3 and saved["accounts"][2]["algo"] == "SHA512", page.input_value("#txt")[:80])
    page.fill("#k", "2"); page.fill("#n", "3"); page.uncheck("#usepass")
    page.click("#dolock")
    wait(page, "!document.getElementById('lresult').hidden || document.getElementById('lstatus').classList.contains('bad')", 60000)
    c4 = page.input_value("#ctext"); s4 = page.locator("#shardlist code").all_inner_texts()
    check("daftar akun terkunci berhasil", page.is_visible("#lresult"), page.inner_text("#lstatus"))
    page.click("#t-totp"); page.click("#tclear")
    check("Hapus semua mengosongkan daftar dan menyembunyikan tombol", page.locator("#tlist li").count() == 0 and not page.is_visible("#tbar"))
    st = open_with(c4, s4[:2])
    check("buka daftar akun: tombol Muat 3 akun muncul", "Berhasil" in st and page.is_visible("#ototp") and "3 akun" in page.inner_text("#ototp"), st)
    page.click("#ototp")
    wait(page, "document.querySelectorAll('#tlist .tcode').length === 3 && ![...document.querySelectorAll('#tlist .tcode')].some(e => !e.textContent)")
    check("setelah dimuat, kode sama persis seperti sebelum disimpan", page.is_visible("#p-totp") and codes() == ["07081804", "68084774", "25091201"], codes())
    lock_text("catatan biasa, bukan daftar pengesah", 2, 3)
    st = open_with(page.input_value("#ctext"), page.locator("#shardlist code").all_inner_texts()[:2])
    check("teks biasa tidak menawarkan Muat ke Pengesah", "Berhasil" in st and not page.is_visible("#ototp"), st)
    lock_text('{"aegis":"totp-list","v":1,"accounts":[{"label":"x","issuer":"","algo":"MD5","digits":6,"period":30,"secret":"JBSWY3DPEHPK3PXP"}]}', 2, 3)
    st = open_with(page.input_value("#ctext"), page.locator("#shardlist code").all_inner_texts()[:2])
    check("daftar pengesah rusak ditolak dengan pesan", "rusak" in st and not page.is_visible("#ototp"), st)

    # bersihkan
    page.click("#t-lock"); page.click("#lclear")
    page.click("#t-totp")
    check("Bersihkan layar juga menghapus akun pengesah dari memori", page.locator("#tlist li").count() == 0)
    page.click("#t-lock")
    check("bersihkan layar menghapus semua", page.input_value("#txt") == "" and page.input_value("#ctext") == "" and not page.is_visible("#lresult"))
    page.click("#t-about")
    check("tab Tentang memuat batas yang jujur", "tidak bisa diretas" in page.inner_text("#p-about"))
    if SHOT:
        page.click("#t-open"); page.screenshot(path=os.path.join(SHOT, "open.png"), full_page=True)

    # ---------- isolasi ----------
    page.click("#t-lock")
    csp_text = page.evaluate("document.querySelector('meta[http-equiv=Content-Security-Policy]').content")
    check("CSP: Trusted Types, tanpa bingkai, pekerja, objek, jaringan", all(x in csp_text for x in ["require-trusted-types-for 'script'", "trusted-types 'none'", "frame-src 'none'", "worker-src 'none'", "object-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'", "default-src 'none'"]), csp_text)
    r = page.evaluate("(function(){try{document.createElement('div').innerHTML='<b>x</b>';return 'diizinkan'}catch(e){return e.name}})()")
    check("Trusted Types memblokir innerHTML (sumber XSS DOM)", r == "TypeError", r)
    r = page.evaluate("(function(){try{var s=document.createElement('script');s.textContent='1';document.body.appendChild(s);return 'diizinkan'}catch(e){return e.name}})()")
    check("Trusted Types memblokir skrip sisipan", r == "TypeError", r)
    with tempfile.TemporaryDirectory() as d2:
        wp = os.path.join(d2, "bungkus.html")
        open(wp, "w").write('<!doctype html><iframe src="file://%s" width="390" height="800"></iframe>' % PAGE)
        p2 = ctx.new_page(); p2.goto("file://" + wp); time.sleep(1.5)
        inner = [f for f in p2.frames if f != p2.main_frame]
        txt = inner[0].evaluate("document.body.textContent") if inner else ""
        has_ui = inner[0].evaluate("!!document.getElementById('dolock')") if inner else True
        check("halaman menolak tampil di dalam bingkai (anti-clickjacking)", "tidak boleh ditampilkan di dalam bingkai" in txt and not has_ui, txt[:80])
        p2.close()
    check("catatan online tampil saat online", page.is_visible("#online"))
    ctx.set_offline(True)
    wait(page, "document.getElementById('online').hidden === true")
    check("catatan online hilang saat offline (mode pesawat)", not page.is_visible("#online"))
    ctx.set_offline(False)
    wait(page, "document.getElementById('online').hidden === false")
    check("catatan online muncul lagi saat kembali online", page.is_visible("#online"))

    # pembersihan otomatis setelah 15 menit tanpa aktivitas
    page.click("#t-totp"); add_uri("otpauth://totp/idle?secret=JBSWY3DPEHPK3PXP")
    page.click("#t-lock"); page.click("#m-text"); page.fill("#txt", "rahasia idle")
    page.evaluate("() => { window.__NOW = Date.now() + 14 * 60 * 1000; }"); time.sleep(6.5)
    check("belum dibersihkan pada menit ke-14", page.input_value("#txt") == "rahasia idle")
    page.evaluate("() => { window.__NOW = Date.now() + 2 * 60 * 1000; }"); time.sleep(6.5)
    check("dibersihkan otomatis setelah 15 menit tanpa aktivitas (rahasia dan akun pengesah)", page.input_value("#txt") == "" and "otomatis" in page.inner_text("#lstatus") and page.evaluate("document.querySelectorAll('#tlist li').length") == 0, page.inner_text("#lstatus"))

    net = [u for u in requests if not u.startswith(("file:", "data:", "blob:"))]
    check("tidak ada permintaan jaringan", not net, net)
    # dua uji Trusted Types di atas memang sengaja memicu pelanggaran; selain itu harus nol
    expected = ("TrustedHTML", "TrustedScript", "trusted-types-sink")
    other = [e for e in errors if not any(x in e for x in expected)]
    check("tidak ada pelanggaran CSP atau galat konsol (selain pemicu uji sengaja)", not other and len(errors) - len(other) == 4, errors[:6])
    check("tidak ada dialog (alert) muncul", not dialogs)
    b.close()

print("\n%d/%d lulus" % (total - len(fails), total))
sys.exit(1 if fails else 0)
