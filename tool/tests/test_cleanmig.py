"""cleanmig の自動テスト。 python3 -m unittest discover -s tool/tests

改ざんの検出漏れを測る試験は、ここには含まない(README「分かっている限界」)。
"""
import contextlib
import gzip
import http.server
import io
import json
import ssl
import sys
import tempfile
import threading
import unicodedata
import unittest
import urllib.error
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cleanmig as c  # noqa: E402


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = c.main([str(a) for a in argv])
    return code, out.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name).resolve()

    def site(self, **files):
        d = self.t / "site"
        for k, v in {"index.html": "<h1>ok</h1>", "404.html": "x", **files}.items():
            f = d / k
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(v if isinstance(v, bytes) else v.encode())
        return d

    def highs(self, d, **kw):
        return {(f["category"], f["where"]) for f in c.gate(d, **kw).findings if f["severity"] == "HIGH"}


class Gate(Base):
    def test_clean(self):
        self.assertEqual(c.gate(self.site()).findings, [])

    def test_blocks(self):
        d = self.site(**{"a.php": "x", ".env": "x", "db.sql": "x", ".well-known/security.txt": "ok", "p.html": "【要記入】",
                         "k.txt": "-----BEGIN " + "PRIVATE KEY-----", "h.html": "https://cms.example.com/"})
        self.assertEqual({w for _, w in self.highs(d, forbid=["cms.example.com"])}, {"a.php", ".env", "db.sql", "p.html", "k.txt", "h.html"})

    def test_external_script_needs_approval(self):
        d = self.site(**{"p.html": '<script src="https://t.example/x.js"></script><script src="https://www.example.com/a.js"></script>', "a.js": ""})
        self.assertEqual(self.highs(d, own=["www.example.com"]), {("未承認の外部スクリプト", "p.html")})
        self.assertEqual(self.highs(d, own=["www.example.com"], allow_hosts=["t.example"]), set())

    def test_external_form_and_refresh(self):
        d = self.site(**{"a.html": '<form action="https://f.example/x"></form>', "b.html": '<meta http-equiv="refresh" content="0; url=https://r.example/">',
                         "c.html": '<form action="/ok"></form>'})
        self.assertEqual(self.highs(d), {("未承認の外部送信先", "a.html"), ("未承認の外部自動転送", "b.html")})

    def test_missing_asset(self):
        self.assertEqual(self.highs(self.site(**{"a/p.html": '<link rel="stylesheet" href="../no.css">'})), {("参照切れ", "no.css")})

    def test_binary_is_not_php(self):
        self.assertEqual(self.highs(self.site(**{"f.woff2": b"\x00\x12<?=;}\xca\x8e\xff\x00"})), set())


class Dump(Base):
    SQL = ("-- c\nCREATE TABLE `wp_users` (\n  `ID` bigint,\n  `user_login` varchar(60),\n  PRIMARY KEY (`ID`)\n);\n"
           "/*!40000 ALTER TABLE `wp_users` DISABLE KEYS */;\n"
           r"INSERT INTO `wp_users` VALUES (1,'a\'b;''c),(\\'),(2,NULL),(3,0x6162),(4,'INSERT INTO `x` VALUES (1);');" "\n"
           "INSERT INTO `t` (`k`, `v`) VALUES ('改行\\n', _binary 'z');\n")

    def test_parse(self):
        rows = list(c.parse_dump(self.SQL.encode()))
        self.assertEqual([r["user_login"] for t, r in rows if t == "wp_users"], [b"a'b;'c),(\\", None, b"ab", b"INSERT INTO `x` VALUES (1);"])
        self.assertEqual(rows[-1], ("t", {"k": "改行\n".encode(), "v": b"z"}))

    def test_trigger_in_mysqldump_form(self):
        sql = b"DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER t AFTER INSERT ON a FOR EACH ROW SET @x=1 */;;\nDELIMITER ;\nINSERT INTO `b` (`k`) VALUES ('v');\n"
        rows = list(c.parse_dump(sql))
        self.assertEqual((rows[0][0], rows[0][1]["kind"]), ("!", "TRIGGER"))
        self.assertEqual(rows[1], ("b", {"k": b"v"}))

    def test_missing_dump_is_a_plain_error(self):
        with self.assertRaises(SystemExit):
            run("scan", "--sql", self.t / "none.sql", "--out", self.t / "r")

    def test_truncated_is_reported(self):
        f = self.t / "d.sql"
        f.write_text(self.SQL[:-80], "utf-8")
        rep = c.Report("t", "t")
        c.scan_db(f, rep)
        self.assertTrue(any("途中で止まった" in g for g in rep.gaps))


class Scan(Base):
    def test_refuses_output_inside_source(self):
        d = self.site()
        with self.assertRaises(SystemExit):
            run("scan", d, "--out", d / "report")

    def test_offline_never_connects_and_source_is_unchanged(self):
        d = self.site(**{"wp-includes/version.php": "<?php $wp_version = '7.2'; $wp_local_package = 'ja';"})
        before = {p: p.read_bytes() for p in d.rglob("*") if p.is_file()}
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("通信した")):
            code, _ = run("scan", d, "--offline", "--out", self.t / "r")
        self.assertEqual(before, {p: p.read_bytes() for p in d.rglob("*") if p.is_file()})
        r = json.loads((self.t / "r/report.json").read_text("utf-8"))
        self.assertEqual(r["contacted_urls"], [])
        self.assertTrue(any("照合していない" in g for g in r["not_checked"]))
        self.assertNotEqual(code, 0)

    def theme_site(self, slug):
        d = self.site(**{"wp-includes/version.php": "<?php $wp_version = '7.2'; $wp_local_package = 'ja';",
                         "wp-content/themes/%s/style.css" % slug: "/*\nTheme Name: T\nVersion: 1.0\n*/",
                         "wp-content/themes/%s/extra.php" % slug: "<?php echo 1;"})
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("pub/style.css", "/*\nTheme Name: T\nVersion: 1.0\n*/")

        def fake(req, timeout=0):
            if req.full_url.endswith("/theme/pub.1.0.zip"):
                return io.BytesIO(buf.getvalue())
            raise urllib.error.URLError("404")
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            run("scan", d, "--out", self.t / "r")
        return {(f["category"], f["where"]) for f in json.loads((self.t / "r/report.json").read_text("utf-8"))["findings"]}

    def test_extra_file_in_official_theme(self):
        self.assertIn(("テーマに余分なファイル", "wp-content/themes/pub/extra.php"), self.theme_site("pub"))

    def test_missing_core_files_are_grouped(self):
        d = self.site(**{"wp-includes/version.php": "<?php $wp_version = '7.2'; $wp_local_package = 'ja';"})
        for n, want in ((20, 20), (21, 1)):
            core = {"wp-admin/f%d.php" % i: "0" * 32 for i in range(n)}
            with mock.patch("urllib.request.urlopen", side_effect=lambda req, timeout=0: io.BytesIO(json.dumps({"checksums": core}).encode())):
                run("scan", d, "--out", self.t / "r")
            r = json.loads((self.t / "r/report.json").read_text("utf-8"))
            self.assertEqual(sum(f["category"] == "本体の欠落" for f in r["findings"]), want)
            self.assertEqual(any("取り直して" in g for g in r["not_checked"]), want == 1)

    def test_custom_theme_is_always_flagged(self):
        self.assertIn(("照合できないコード", "wp-content/themes/my-own"), self.theme_site("my-own"))

    def test_checksum_names_are_validated(self):
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("通信した")):
            self.assertIsNone(c.Checksums().plugin("../x", "1"))
            self.assertIsNone(c.Checksums().plugin("a", "1/../../b"))

    def test_ordinary_code_is_not_high(self):
        # 人気プラグインで実際に誤検知した書き方
        rep = c.Report("t", "t")
        c.check_php("a.php", b"<?php $u = preg_replace('/_+$/', '', $u); header('Content-Type: text/plain'); $r = file_put_contents($p, base64_decode($d));", rep)
        self.assertEqual([f["severity"] for f in rep.findings], ["MEDIUM"])

    def test_report_escapes(self):
        r = c.Report("t", "t")
        r.add("HIGH", "x", "a|b\n<img>", "m")
        self.assertIn(r"a\|b \<img\>", r.markdown())


class Review(Base):
    def why(self, name, src, own=()):
        return {w for _, w, _ in c.review_file(name, src.encode(), frozenset(own))}

    def test_display_code_is_quiet(self):
        src = """<?php /* file_put_contents( */ // unlink(
        get_header(); while ( have_posts() ) : the_post(); the_title( '<h1>', '</h1>' ); endwhile;
        echo esc_html__( 'call me (now)', 'x' ); my_helper( 1 ); get_template_part( 'a' ); ?>"""
        self.assertEqual(self.why("a.php", src, ["my_helper"]), set())

    def test_unknown_function_is_listed(self):
        self.assertEqual(self.why("a.php", "<?php some_unknown_thing(1);"), {"許可リストにない命令"})
        self.assertEqual(self.why("a.php", "<?php new SomeUnknown(1);"), {"許可リストにないクラス"})

    def test_line_numbers(self):
        self.assertEqual([n for n, _, _ in c.review_file("a.php", b"<p>\n</p>\n<?php\n/* a\nb */\n$x = \"q\nr\";\nsome_unknown_thing();")], [8])

    def test_external_hosts(self):
        self.assertIn("外部の接続先", self.why("a.php", '<?php ?><a href="https://site.invalid.jp/">x</a>'))

    def test_spam_words(self):
        self.assertIn("スパムによくある言葉", self.why("a.html", "<p>オンラインカジノ</p>"))
        self.assertIsNone(c.SPAM.search("specialist カジュアル 時計のコピー機 シアターリスト"))


class Ransom(Base):
    def test_signs(self):
        import random
        rnd = random.Random(1)
        noise = lambda n: b"\x01" + bytes(rnd.randrange(256) for _ in range(n))
        rep = c.Report("t", "t")
        for i in range(5):
            c.check_ransom("a%d.jpg" % i, noise(6000), rep)
        c.check_ransom("b.pdf.locked", noise(6000), rep)
        c.check_ransom("ok.jpg", b"\xff\xd8\xff" + noise(6000), rep)
        c.check_ransom("app.js.gz", noise(6000), rep)
        c.check_ransom("article.html", "ランサムウェアでファイルが暗号化される仕組み".encode(), rep)
        c.summarize_ransom(rep)
        self.assertEqual({f["where"] for f in rep.findings}, {"a0.jpg", "a1.jpg", "a2.jpg", "a3.jpg", "a4.jpg", "b.pdf.locked"})
        self.assertEqual({f["severity"] for f in rep.findings}, {"HIGH"})

    def test_area_not_checked_is_said_so(self):
        rep = c.Report("t", "t")
        rep.checked.add("プラグイン")
        self.assertEqual((rep.areas()["プラグイン"], rep.areas()["本体"]), ("検出なし", "検査していない"))


class Logs(Base):
    """擬似ログ。IPは文書用の範囲(RFC 5737)、パスはすべて架空。"""
    REP = {"findings": [
        {"severity": "HIGH", "category": "uploads内のPHP", "where": "wp-content/uploads/2026/x.php:3", "message": "", "evidence": ""},
        {"severity": "HIGH", "category": "テーマの改変", "where": "wp-content/themes/t/a.js", "message": "", "evidence": ""},
        {"severity": "HIGH", "category": "本体の改変", "where": "index.php", "message": "", "evidence": ""},
        {"severity": "HIGH", "category": "本体に余分なファイル", "where": "wp-includes/never.php", "message": "", "evidence": ""},
        {"severity": "MEDIUM", "category": "照合できないコード", "where": "wp-content/themes/t", "message": "", "evidence": ""}]}

    @staticmethod
    def line(ip, minute, req, status, size=100, day=1, pre="%s - -"):
        return '%s [%02d/Dec/2026:%02d:%02d:00 +0900] "%s HTTP/1.1" %d %s "-" "UA"\n' % (pre % ip, day, minute // 60, minute % 60, req, status, size)

    def logs(self, text, *opts, name="access.log", scan=None):
        d = self.t / "logs"
        d.mkdir(exist_ok=True)
        (d / name).write_bytes(text if isinstance(text, bytes) else text.encode())
        if scan:
            (self.t / "scan.json").write_text(json.dumps(scan), "utf-8")
            opts += ("--scan", self.t / "scan.json")
        code, _ = run("logs", d, "--out", self.t / "r", *opts)
        self.r = json.loads((self.t / "r/report.json").read_text("utf-8"))
        self.code = code
        return {(f["severity"], f["category"], f["where"]) for f in self.r["findings"]}

    def test_formats(self):
        L = self.line
        for pre, want in (("%s - -", "192.0.2.1"), ("www.example.com %s - -", "192.0.2.1"), ("www.example.com:443 %s - -", "192.0.2.1"), ("%s - john doe", "192.0.2.1")):
            self.assertEqual(c.parse_log_line(L("192.0.2.1", 0, "GET /a", 200, pre=pre))[0], want)
        self.assertEqual(c.parse_log_line(L("2001:db8::1", 0, "GET /a", 200))[0], "2001:db8::1")
        self.assertEqual(c.parse_log_line(L("host.example.net", 0, "GET /a", 200))[0], "host.example.net")
        self.assertEqual(c.parse_log_line(L("192.0.2.1", 0, "GET //a/../%77p-login.php?x=1", 200))[3:5], ("/wp-login.php", "x=1"))
        self.assertEqual(c.parse_log_line('192.0.2.1 - - [01/Dec/2026:00:00:00 +0900] "\\x16\\x03" 400 0')[2], "")
        self.assertEqual(c.parse_log_line('192.0.2.1 - - [01/Dec/2026:00:00:00 +0900] "GET /a" 200 5')[3], "/a")
        for bad in ("", "x", "a [99/Foo/2026:00:00:00 +0900] \"GET / HTTP/1.1\" 200 1", "[error] PHP Warning"):
            self.assertIsNone(c.parse_log_line(bad))

    def test_ordinary_site_is_quiet(self):
        L, t = self.line, ""
        for i in range(50):
            t += L("198.51.100.%d" % i, i, "GET /?p=%d" % i, 200) + L("198.51.100.%d" % i, i, "GET /wp-content/uploads/a.jpg", 200)
            t += L("203.0.113.%d" % i, i, "POST /wp-login.php", 200) + L("203.0.113.%d" % i, i, "GET /wp-content/uploads/shell.php", 404)
            t += L("203.0.113.%d" % i, i, "GET /.env", 404) + L("203.0.113.9", i, "POST /xmlrpc.php", 200)
        t += L("192.0.2.1", 60, "POST /wp-login.php", 200) * 3 + L("192.0.2.1", 61, "POST /wp-login.php", 302) + L("192.0.2.1", 61, "GET /wp-admin/", 200)
        t += L("192.0.2.1", 62, "POST /wp-admin/admin-ajax.php", 200) + L("192.0.2.1", 62, "POST /wp-admin/post.php", 302)
        t += L("198.51.100.1", 63, "GET /sitemap.xml.gz", 200) + L("198.51.100.1", 63, "GET /wp-content/uploads/catalog.zip", 200)
        t += L("198.51.100.1", 63, "GET /wp-content/uploads/index.php", 200, 0) + L("203.0.113.5", 64, "GET /wp-admin/user-new.php", 302)
        self.assertEqual({x for x in self.logs(t) if x[0] != "INFO"}, set())
        self.assertIn(("INFO", "管理画面の利用", "192.0.2.1"), self.logs(t))

    def test_scan_findings_that_were_opened(self):
        L = self.line
        t = (L("203.0.113.1", 1, "POST /blog/wp-content/uploads/2026/x.php?cmd=SECRETVALUE", 200) + L("198.51.100.1", 2, "GET /blog/wp-content/themes/t/a.js?ver=1", 304)
             + L("198.51.100.1", 2, "GET /blog/index.php", 200) + L("203.0.113.1", 3, "GET /blog/wp-admin/", 200) + L("203.0.113.1", 4, "GET /other/wp-includes/never.php", 404))
        got = self.logs(t, scan=self.REP)
        self.assertEqual({x for x in got if x[0] != "INFO"}, {
            ("HIGH", "使われた形跡", "wp-content/uploads/2026/x.php"), ("HIGH", "使われた形跡", "wp-content/themes/t/a.js"),
            ("MEDIUM", "使われた形跡", "index.php"), ("HIGH", "管理画面の利用", "203.0.113.1")})
        self.assertIn("4個のうち、期間内に開かれた記録があるもの 3個", self.r["facts"]["検査との突き合わせ"])
        self.assertNotIn("SECRETVALUE", "".join(p.read_text("utf-8") for p in (self.t / "r").iterdir()))

    def test_php_that_should_not_be_opened(self):
        L = self.line
        t = (L("203.0.113.1", 1, "GET /wp-content/uploads/a.php", 200) + L("203.0.113.1", 1, "GET /wp-content/uploads/b.php/x.jpg", 500)
             + L("203.0.113.1", 1, "GET /wp-admin/evil.php", 200) + L("203.0.113.1", 1, "POST /wp-includes/z.php", 200, 0) + L("203.0.113.1", 1, "GET /q.php", 200)
             + L("203.0.113.1", 1, "GET /backup.zip", 200) + L("203.0.113.1", 1, "GET /.git/config", 200) + L("203.0.113.1", 1, "GET /db.sql", 403))
        self.assertEqual(self.logs(t), {
            ("HIGH", "uploads内のPHP", "/wp-content/uploads/a.php"), ("MEDIUM", "uploads内のPHP", "/wp-content/uploads/b.php"),
            ("MEDIUM", "標準にないPHP", "/wp-admin/evil.php"), ("MEDIUM", "標準にないPHP", "/wp-includes/z.php"), ("MEDIUM", "標準にないPHP", "/q.php"),
            ("MEDIUM", "取られた可能性", "/backup.zip"), ("MEDIUM", "取られた可能性", "/.git/config")})

    BREAK = [("POST /wp-login.php", 200)] * 12 + [("POST /wp-login.php", 302), ("GET /wp-admin/index.php", 200), ("POST /wp-admin/update.php?action=upload-plugin", 200)]

    def test_break_in_across_rotated_files(self):
        t = [self.line("203.0.113.1", i, q, s) for i, (q, s) in enumerate(self.BREAK)]
        d = self.t / "logs"
        d.mkdir()
        (d / "access.log.1.gz").write_bytes(gzip.compress("".join(t[:9]).encode()))  # 名前順では後ろになる
        got = self.logs("".join(t[9:]))
        self.assertTrue({("HIGH", "ログインの突破", "203.0.113.1"), ("HIGH", "管理画面での操作", "203.0.113.1")} <= got)

    def test_order_matters(self):
        t = [self.line("203.0.113.1", i, q, s) for i, (q, s) in enumerate([self.BREAK[12]] + self.BREAK[:12])]
        self.assertNotIn("ログインの突破", {x[1] for x in self.logs("".join(t))})

    def test_logged_out_request_is_not_an_operation(self):
        self.assertEqual(self.logs(self.line("203.0.113.1", 1, "POST /wp-admin/user-new.php", 302)), set())

    def test_known_ip_and_login_path(self):
        t = "".join(self.line(ip, i, q, s) for ip in ("192.0.2.1", "203.0.113.1") for i, (q, s) in enumerate([("POST /my-login/", 302), ("GET /wp-admin/", 200)]))
        got = self.logs(t, "--known-ip", "192.0.2.0/24", "--login-path", "my-login")
        self.assertEqual(got, {("MEDIUM", "管理画面の利用", "203.0.113.1")})
        self.assertFalse(any("--login-path" in g for g in self.r["not_checked"]))
        self.logs(t)
        self.assertTrue(any("--login-path" in g for g in self.r["not_checked"]))

    def test_what_could_not_be_checked(self):
        t = self.line("172.68.1.1", 1, "GET /", 200) + self.line("172.68.1.1", 1, "GET /", 200, day=5) + "junk\n" + "x" * 200000 + "\n"
        self.logs(t)
        gaps = " ".join(self.r["not_checked"])
        for w in ("記録が1行もない日: 3日", "読めない行: 2 / 4", "Cloudflare", "より前のことは"):
            self.assertIn(w, gaps)
        self.assertEqual(self.code, 2)
        self.logs(b"\x1f\x8b broken", name="access.log")
        self.assertTrue(any("調べられていない" in g for g in self.r["not_checked"]))

    def test_never_connects_and_share_has_no_details(self):
        t = "".join(self.line("203.0.113.1", i, q, s) for i, (q, s) in enumerate(self.BREAK)) + self.line("203.0.113.1", 30, "GET /secret-client/backup.sql", 200)
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("通信した")):
            self.logs(t)
        share = (self.t / "r/share.txt").read_text("utf-8")
        self.assertIn("HIGH ログインの突破: 1", share)
        for w in ("203.0.113", "secret-client", str(self.t)):
            self.assertNotIn(w, share)

    def test_summary(self):
        self.logs(self.line("203.0.113.1", 1, "GET /", 200))
        case = self.t / "case"
        (case / "report-logs").mkdir(parents=True)
        (case / "report-logs/report.json").write_text((self.t / "r/report.json").read_text("utf-8"), "utf-8")
        (case / "fetch-result.txt").write_text("match\n")
        run("summary", "--case", case, "--out", self.t / "s")
        md = (self.t / "s/summary.md").read_text("utf-8")
        for w in ("ファイル | 拾えた(移転元と全件一致)", "DB | 拾えていない", "| 2. 汚染されていないか | ファイル | 調べられなかった |",
                  "| 3. 不正アクセスの跡 | DB(管理者、自動処理、埋め込み) | 調べられなかった |", "アクセスログ | 見つからなかった(調べられなかった項目あり)"):
            self.assertIn(w, md)


class Dns(Base):
    """架空のドメイン。DNSには問い合わせず、決めた答えを返す。"""
    BASE = {("example.jp", "NS"): ["ns1.host.example"], ("example.jp", "A"): ["192.0.2.1"], ("www.example.jp", "CNAME"): ["example.jp"],
            ("example.jp", "MX"): ["10 mail.example.jp"], ("mail.example.jp", "A"): ["192.0.2.1"],
            ("example.jp", "TXT"): ["v=spf1 include:_spf.host.example ~all"], ("s1._domainkey.example.jp", "TXT"): ["v=DKIM1; p=" + "A" * 300]}
    ZONE = """;; Domain:     example.jp.
$ORIGIN example.jp.
example.jp.\t3600\tIN\tSOA\ta.ns.cloudflare.com. dns.cloudflare.com. 1 10000 2400 604800 3600
example.jp.\t86400\tIN\tNS\ta.ns.cloudflare.com.
example.jp.\t1\tIN\tA\t192.0.2.1 ; cf_tags=cf-proxied:true
www.example.jp.\t1\tIN\tCNAME\texample.jp. ; cf_tags=cf-proxied:true
mail\t1\tIN\tA\t192.0.2.1 ; cf_tags=cf-proxied:%s
@\t1\tIN\tMX\t10 mail.example.jp.
@\t1\tIN\tTXT\t"v=spf1 include:_spf.host.example ~all"
s1._domainkey\t1\tIN\tTXT\t"v=DKIM1; p=%s" "%s"
"""

    def dns(self, records, zone=None, *opts):
        def fake(name, kind):
            return [(k, v, 3600) for (n, k), vals in records.items() if n == name and k in (kind, "CNAME") for v in vals]
        if zone is not None:
            (self.t / "z.txt").write_text(zone, "utf-8")
            opts += ("--zone-file", self.t / "z.txt")
        with mock.patch.object(c, "doh", side_effect=fake):
            run("dns", "example.jp", "--out", self.t / "r", *opts)
        self.r = json.loads((self.t / "r/report.json").read_text("utf-8"))
        return {(f["severity"], f["category"], f["where"]) for f in self.r["findings"]}

    def test_complete_copy_is_quiet(self):
        got = self.dns(self.BASE, self.ZONE % ("false", "A" * 250, "A" * 50))
        self.assertEqual({x for x in got if x[0] != "INFO"}, set())
        self.assertIn(("INFO", "メールの届け先", "mail.example.jp"), got)
        self.assertIn("192.0.2.1", (self.t / "r/dns-before.txt").read_text("utf-8"))

    def test_proxied_mail_and_missing_records(self):
        z = self.ZONE % ("true", "A" * 250, "A" * 49)  # 鍵が1文字違う
        z = "\n".join(x for x in z.splitlines() if "MX" not in x)
        got = self.dns(self.BASE, z)
        self.assertEqual({x for x in got if x[0] != "INFO"}, {("HIGH", "写し漏れ", "example.jp MX"), ("HIGH", "写し漏れ", "s1._domainkey.example.jp TXT"), ("HIGH", "プロキシ", "mail.example.jp")})

    def test_shapes_that_stop_mail(self):
        r = {**self.BASE, ("example.jp", "MX"): ["0 example.jp"], ("example.jp", "DS"): ["1 13 2 AB"], ("example.jp", "TXT"): ["v=spf1 a mx ~all"]}
        got = self.dns(r)
        self.assertTrue({("HIGH", "メールの届け先", "example.jp"), ("HIGH", "DNSSEC", "example.jp"), ("MEDIUM", "SPF", "example.jp")} <= got)
        r = {**self.BASE, ("mail.example.jp", "CNAME"): ["example.jp"]}
        r.pop(("mail.example.jp", "A"))
        self.assertIn(("HIGH", "メールの届け先", "mail.example.jp"), self.dns(r))

    def test_caa_without_new_issuer(self):
        for issuer, want in (("jprs.jp", "MEDIUM"), ("letsencrypt.org", "INFO")):
            got = self.dns({**self.BASE, ("example.jp", "CAA"): ["0 issue " + issuer]})
            self.assertIn((want, "CAA", "example.jp"), got)

    def test_nested_subdomains(self):
        r = {**self.BASE, ("shop.example.jp", "A"): ["192.0.2.1"], ("www.shop.example.jp", "A"): ["192.0.2.1"], ("a.dev.example.jp", "A"): ["192.0.2.2"]}
        with mock.patch.object(c, "ct_names", return_value=["dev.example.jp", "a.dev.example.jp", "gone.example.jp"]):
            got = self.dns(r, None, "--ct")
        self.assertEqual({x for x in got if x[1] == "二重のサブドメイン"}, {("MEDIUM", "二重のサブドメイン", "www.shop.example.jp"), ("MEDIUM", "二重のサブドメイン", "a.dev.example.jp")})
        z = self.ZONE % ("false", "A" * 250, "A" * 50) + "shop\t1\tIN\tA\t192.0.2.1\nwww.shop\t1\tIN\tA\t192.0.2.1 ; cf_tags=cf-proxied:true\n"
        with mock.patch.object(c, "ct_names", side_effect=OSError("503")):
            got = self.dns(r, z, "--ct", "--name", "a.dev")
        self.assertTrue({("HIGH", "二重のサブドメイン", "www.shop.example.jp"), ("MEDIUM", "写し漏れ", "a.dev.example.jp A")} <= got)
        self.assertTrue(any("公開記録を読めなかった" in g for g in self.r["not_checked"]))

    def test_certificate_log_names(self):
        rows = [{"name_value": "*.a.example.jp\nWWW.b.example.jp"}, {"name_value": "example.jp"}, {"name_value": "evil.jp\nx@example.jp"}]
        with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(json.dumps(rows).encode())):
            self.assertEqual(c.ct_names("example.jp"), ["a.example.jp", "www.b.example.jp"])

    def test_wildcard_is_not_counted_as_records(self):
        with mock.patch.object(c, "doh", side_effect=lambda n, k: [(k, "192.0.2.9", 60)] if k in ("A", "NS") else []):
            run("dns", "example.jp", "--out", self.t / "r")
        r = json.loads((self.t / "r/report.json").read_text("utf-8"))
        self.assertIn("何でも受けるレコード", {f["category"] for f in r["findings"]})
        self.assertEqual(r["facts"]["見つかったレコード"], "2件")

    def test_input_errors(self):
        for bad in ("http://example.jp", "example", "-x.jp"):
            with self.assertRaises(SystemExit):
                run("dns", "--out", self.t / "r", "--", bad)
        with self.assertRaises(SystemExit):  # www を付けたとき
            self.dns({})
        with self.assertRaises(SystemExit):  # 別のドメインのファイル
            self.dns(self.BASE, "other.example.\t1\tIN\tA\t192.0.2.1\n")

    def test_txt_is_normalized(self):
        self.assertEqual(c.rr_value("TXT", '"v=DKIM1; p=AB" "CD\\;"'), "v=DKIM1; p=ABCD;")
        self.assertEqual(c.rr_value("MX", "10 Mail.Example.JP."), "10 mail.example.jp")


class Cert(Base):
    @staticmethod
    def made(names, start, end, issuer="Let's Encrypt", org=None):
        """今日を0日目として、start日目から end日目まで有効な証明書。"""
        import datetime as dt
        day = lambda n: (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=n, hours=1)).strftime("%b %d %H:%M:%S %Y GMT")
        return {"subject": ((("commonName", names[0]),),) + (((("organizationName", org),),) if org else ()), "issuer": ((("organizationName", issuer),),),
                "notBefore": day(start), "notAfter": day(end), "subjectAltName": tuple(("DNS", n) for n in names)}

    def cert(self, answers, *args):
        def fake(host, port, ip=None, check_name=True):
            r = answers[(host, port, check_name)] if (host, port, check_name) in answers else answers[(host, port)]
            if isinstance(r, Exception):
                raise r
            return r
        with mock.patch.object(c, "tls_get", side_effect=fake), mock.patch.object(c, "has_ca", return_value=True):
            run("cert", *args, "--out", self.t / "r")
        self.r = json.loads((self.t / "r/report.json").read_text("utf-8"))
        return {(f["severity"], f["category"], f["where"]) for f in self.r["findings"]}

    def test_healthy_is_quiet(self):
        self.assertEqual(self.cert({("www.example.jp", 443): (self.made(["www.example.jp"], -30, 60), "")}, "www.example.jp"), set())
        self.assertIn("あと60日、全90日", self.r["facts"]["www.example.jp"])

    def test_things_to_notice(self):
        got = self.cert({("www.example.jp", 443): (self.made(["www.example.jp", "a.b.example.jp"], -355, 10, org="Example KK"), "max-age=300; includeSubDomains")}, "www.example.jp")
        self.assertEqual({(s, k) for s, k, _ in got}, {("MEDIUM", "期限"), ("INFO", "証明書の種類"), ("MEDIUM", "https必須(HSTS)"), ("INFO", "同じ証明書の名前")})

    def test_short_lived_certificate_is_not_flagged(self):
        self.assertEqual(self.cert({("www.example.jp", 443): (self.made(["www.example.jp"], -2, 5), "max-age=0")}, "www.example.jp"), set())

    def test_bad_certificates(self):
        def bad(code):
            e = ssl.SSLCertVerificationError("x")
            e.verify_code, e.verify_message = code, "x"
            return e
        got = self.cert({("old.example.jp", 443): bad(10), ("www.example.jp", 443): bad(62), ("www.example.jp", 443, False): (self.made(["other.example"], -1, 80), ""),
                         ("mail.example.jp", 993): bad(20), ("off.example.jp", 443): OSError("refused")},
                        "old.example.jp", "www.example.jp", "mail.example.jp:993", "off.example.jp")
        self.assertTrue({("HIGH", "証明書", "old.example.jp"), ("HIGH", "証明書", "www.example.jp"), ("MEDIUM", "証明書", "mail.example.jp:993")} <= got)
        self.assertTrue(any("off.example.jp" in g for g in self.r["not_checked"]))

    def test_python_without_ca_list_stops(self):
        with mock.patch.object(c, "has_ca", return_value=False), self.assertRaises(SystemExit):
            run("cert", "www.example.jp", "--out", self.t / "r")

    def test_input_errors(self):
        for bad in ("https://www.example.jp", "www.example.jp:0", "x"):
            with self.assertRaises(SystemExit):
                run("cert", bad, "--out", self.t / "r")


class Share(Base):
    SECRETS = ("yamada", "山田", "hanako", "090-", "5678", "203.0.113.9", "hunter2", "unter2", "Babcdef")

    def make(self, *extra):
        php = lambda tail: "<?php eval(base64_decode($_POST['a'])); " + tail
        root = self.site(**{
            "wp-includes/version.php": "<?php $wp_version = '7.2'; $wp_local_package = 'ja';",
            "wp-content/themes/yamada-corp/style.css": "/*\nTheme Name: Y\nVersion: 1\n*/",
            "wp-content/themes/yamada-corp/f.php": "<?php $db_password = 'hunter22'; system($_GET['c']);",
            "wp-content/uploads/山田.php": php("/* 090-1234-5678 info@yamada-corp.co.jp */"),
            "wp-content/uploads/b.php": php("/* yamada_admin password=hunter22 */"),
            "wp-content/uploads/c.php": php("/* 7777777777777 */ $x='https://www.yamada-corp.co.jp/';")})
        sql = self.t / "d.sql"
        t = lambda name, cols, row: "CREATE TABLE `%s` (\n%s\n);\nINSERT INTO `%s` VALUES %s;\n" % (name, ",\n".join("  `%s` text" % x for x in cols), name, row)
        sql.write_text(t("wp_options", ("option_id", "option_name", "option_value"), "(1,'home','https://www.yamada-corp.co.jp')")
                       + t("wp_users", ("ID", "user_login", "user_pass", "user_email", "user_registered"), "(1,'yamada_admin','$P$Babcdefghijk','yamada@yamada-corp.co.jp','2020-01-01 00:00:00')")
                       + t("wp_usermeta", ("umeta_id", "user_id", "meta_key", "meta_value"), "(1,1,'wp_capabilities','a:1:{s:13:\"administrator\";b:1;}')")
                       + t("wp_posts", ("ID", "post_content"), "(5,'山田花子 090-1234-5678<div style=\"display:none\"><a href=\"https://casino.example/\">x</a></div>')"), "utf-8")
        log = self.t / "access.log"
        log.write_text('203.0.113.9 - - [20/Dec/2026:10:00:00 +0900] "POST /wp-content/uploads/b.php?email=hanako@example.net HTTP/1.1" 200 5 "-" "curl"\n', "utf-8")
        code, out = run("check", root, "--sql", sql, "--logs", log, "--offline", "--out", self.t / "o", *extra)
        return code, json.loads((self.t / "o/share/send.json").read_text("utf-8"))

    def test_names_and_secrets_are_masked_but_malice_is_kept(self):
        code, d = self.make()
        text = json.dumps(d, ensure_ascii=False)
        for w in self.SECRETS:
            self.assertNotIn(w, text)
        self.assertEqual(code, 1)
        self.assertIn("eval(base64_decode(", text)
        self.assertIn("casino.example", text)
        self.assertTrue({"不審なPHP", "使われた形跡", "管理者", "隠しリンク"} <= {f["category"] for f in d["findings"]})
        local = (self.t / "o/share/keep-local.md").read_text("utf-8")
        self.assertIn("山田.php", local)

    def test_hash_identifies_the_file(self):
        _, d = self.make()
        f = next(f for f in d["findings"] if f["where"].startswith("wp-content/uploads/b.php"))
        self.assertEqual(f["sha256"], c.digest(self.t / "site/wp-content/uploads/b.php", "sha256"))

    def test_unknown_site_name_is_reported(self):
        run("scan", self.site(**{"a.php": "x"}), "--static", "--out", self.t / "r")
        _, out = run("share", self.t / "r/report.json", "--out", self.t / "s")
        self.assertIn("--own-host", out)

    def test_no_evidence_and_hide(self):
        run("scan", self.site(**{"p/secretclient.php": "<?php eval($_GET['x']);"}), "--static", "--out", self.t / "r")
        run("share", self.t / "r/report.json", "--no-evidence", "--hide", "SecretClient", "--own-host", "a.example", "--out", self.t / "s")
        text = (self.t / "s/send.json").read_text("utf-8")
        self.assertNotIn("secretclient", text)
        self.assertEqual({f["evidence"] for f in json.loads(text)["findings"]}, {""})

    def test_refuses_other_json(self):
        (self.t / "x.json").write_text('{"tool": "other"}')
        with self.assertRaises(SystemExit):
            run("share", self.t / "x.json", "--out", self.t / "s")


class Export(Base):
    def test_crawl(self):
        pages = {"/": ("text/html", '<a href="https://cms.example.com/%E6%96%BD/">a</a><link rel="stylesheet" href="/s.css?ver=1">'
                                    '<script>{"u":"https:\\/\\/cms.example.com\\/x\\/"}</script><a href="/wp-admin/">w</a><a href="https://other.example/">o</a>'),
                 "/%E6%96%BD/": ("text/html", '<form method="post" action="/f"></form><img src="/no.png">'),
                 "/s.css": ("text/css", "a{background:url(i.png)}"), "/i.png": ("image/png", "PNG")}
        asked = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append((self.path, self.headers["Host"]))
                t, b = pages.get(self.path, ("text/html", "nf"))
                self.send_response(200 if self.path in pages else 404)
                self.send_header("Content-Type", t)
                self.end_headers()
                self.wfile.write(b.encode())

            def log_message(self, *a):
                pass

        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        out = self.t / "dist"
        code, text = run("export", "--origin", "http://127.0.0.1:%d" % s.server_port, "--host", "cms.example.com", "--public", "https://www.example.com", "--out", out)
        self.assertEqual({p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}, {"index.html", "施/index.html", "s.css", "i.png", "404.html"})
        self.assertNotIn("cms.example.com", (out / "index.html").read_text("utf-8"))
        self.assertIn("https:\\/\\/www.example.com\\/x", (out / "index.html").read_text("utf-8"))
        self.assertEqual({h for _, h in asked}, {"cms.example.com"})
        self.assertNotIn("/wp-admin/", {p for p, _ in asked})
        self.assertEqual(code, 1)
        self.assertIn("/no.png が 404", text)

    def test_relative_dates_become_absolute(self):
        t = '<html lang="%s"><time datetime="2026-12-05T08:00:00+09:00">%s</time>'
        for lang, old, new in (("ja", "6分前", "2026年12月5日"), ("ja", '<a href="/x/">2か月前</a>', '<a href="/x/">2026年12月5日</a>'),
                               ("en-US", "3 days ago", "2026-12-05"), ("ja", "12月 5, 2026", "12月 5, 2026")):
            self.assertEqual(c.fix_ago((t % (lang, old)).encode())[0].decode(), t % (lang, new))
        self.assertEqual(c.fix_ago("<p>創業は3年前</p>".encode()), ("<p>創業は3年前</p>".encode(), 0))

    def test_unsafe_names(self):
        for p in ("/../x", "/a/%2e%2e/x", "/a%2Fb", "/a%5Cb"):
            self.assertIsNone(c.save_name(p, False), p)


class Deploy(Base):
    ARGS = ("--name", "my-site", "--domain", "www.example.com")

    def test_high_blocks_even_with_apply(self):
        d = self.site(**{"a.php": "x"})
        with mock.patch("subprocess.run", side_effect=AssertionError("実行した")):
            code, _ = run("deploy", d, *self.ARGS, "--work", self.t / "w", "--apply", "--yes")
        self.assertEqual(code, 1)

    def test_default_is_dry_run_and_input_untouched(self):
        d, calls, envs = self.site(), [], []
        with mock.patch("subprocess.run", side_effect=lambda cmd, **k: calls.append(cmd) or envs.append(k["env"]) or mock.Mock(returncode=0, stdout="")):
            code, _ = run("deploy", d, *self.ARGS, "--work", self.t / "w")
        self.assertEqual(code, 0)
        self.assertEqual({e["DO_NOT_TRACK"] for e in envs}, {"1"})
        self.assertEqual(calls[-1][-1], "--dry-run")
        self.assertFalse((d / "_headers").exists())

    def test_preview_is_not_indexed(self):
        for opts, want in ((("--workers-dev",), True), (("--domain", "www.example.com"), False)):
            w = self.t / ("w%d" % want)
            with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="")):
                run("deploy", self.site(), "--name", "my-site", *opts, "--work", w)
            self.assertEqual("noindex" in next(w.glob("release-*/site/_headers")).read_text("utf-8"), want)

    def test_account_is_pinned(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="")):
            run("deploy", self.site(), *self.ARGS, "--work", self.t / "w", "--account-id", "a" * 32)
        self.assertIn('accountId: "%s"' % ("a" * 32), next((self.t / "w").glob("release-*/cloudflare.config.ts")).read_text("utf-8"))
        with self.assertRaises(SystemExit):
            run("deploy", self.site(), *self.ARGS, "--work", self.t / "w2", "--account-id", "x")

    def test_apply_needs_typed_name(self):
        with mock.patch.object(c, "need_login"), mock.patch("subprocess.run", side_effect=AssertionError("実行した")), mock.patch("builtins.input", return_value="no"):
            self.assertEqual(run("deploy", self.site(), *self.ARGS, "--work", self.t / "w", "--apply")[0], 1)

    def test_login_is_checked_before_asking(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout='{"authenticated": false}')) as m, mock.patch("builtins.input", side_effect=AssertionError("聞いた")):
            with self.assertRaises(SystemExit) as e:
                run("deploy", self.site(), *self.ARGS, "--work", self.t / "w", "--apply")
        self.assertIn("auth login", str(e.exception))
        self.assertEqual(m.call_count, 1)

    def test_live_page_is_compared(self):
        f = self.site() / "index.html"
        for body, want in ((f.read_bytes(), True), (b"other", False)):
            with mock.patch("urllib.request.urlopen", side_effect=lambda *a, **k: io.BytesIO(body)):
                self.assertEqual(c.confirm_live("x.acct.workers.dev", f, tries=2, wait=0), want)

    def test_aws_apply_order(self):
        calls = []
        outs = json.dumps([{"OutputKey": k, "OutputValue": k} for k in ("BucketName", "DistributionId", "DistributionDomain")])
        with mock.patch("subprocess.run", side_effect=lambda cmd, **k: calls.append(cmd) or mock.Mock(returncode=0, stdout=outs)):
            run("deploy", self.site(), *self.ARGS, "--target", "aws", "--cert-arn", "arn:aws:acm:us-east-1:123456789012:certificate/a", "--work", self.t / "w", "--apply", "--yes")
        self.assertEqual([x[3:5] for x in calls], [["cloudformation", "deploy"], ["cloudformation", "describe-stacks"], ["s3", "sync"], ["cloudfront", "create-invalidation"]])

    def test_public_url_must_be_explicit(self):
        with self.assertRaises(SystemExit):
            run("deploy", self.site(), "--name", "my-site", "--work", self.t / "w")


class Carry(Base):
    T = {"options": ("option_id", "option_name", "option_value"), "users": ("ID", "user_login", "user_email", "display_name"),
         "posts": ("ID", "post_author", "post_date", "post_date_gmt", "post_modified", "post_content", "post_title", "post_excerpt", "post_status",
                   "comment_status", "post_password", "post_name", "post_parent", "guid", "menu_order", "post_type"),
         "postmeta": ("meta_id", "post_id", "meta_key", "meta_value")}

    def dump(self, posts, meta=()):
        rows = {"options": [(1, "home", "https://old.example.jp"), (2, "blogname", "店"), (3, "active_plugins", 'a:1:{i:0;s:9:"foo/a.php";}'), (4, "secret_key", "SECRETVALUE")],
                "users": [(1, "bosslogin", "boss@old.example.jp", "店長")],
                "posts": [(i, 1, "2026-01-01 00:00:00", "2026-01-01 00:00:00", "2026-01-01 00:00:00", body, title, "", st, "open", "", "p%d" % i, 0, "g%d" % i, 0, kind)
                          for i, (kind, st, title, body) in enumerate(posts, 1)],
                "postmeta": [(i, *m) for i, m in enumerate(meta, 1)]}
        q = lambda v: str(v) if isinstance(v, int) else "'%s'" % v.replace("\\", "\\\\").replace("'", "\\'")
        out = []
        for t, cols in self.T.items():
            out.append("CREATE TABLE `wp_%s` (\n%s\n);" % (t, ",\n".join("  `%s` text" % c for c in cols)))
            out += ["INSERT INTO `wp_%s` VALUES (%s);" % (t, ",".join(map(q, r))) for r in rows[t]]
        f = self.t / "db.sql"
        f.write_text("\n".join(out) + "\n", "utf-8")
        return f

    def carry(self, files, posts, meta=()):
        d = self.t / "old"
        for k, v in {"wp-config.php": "<?php $table_prefix = 'wp_';", **files}.items():
            f = d / k
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(v if isinstance(v, bytes) else v.encode())
        code, text = run("carry", d, "--sql", self.dump(posts, meta), "--offline", "--out", self.t / "o")
        self.assertEqual(code, 0, text)
        return (self.t / "o/wordpress.xml").read_text("utf-8"), (self.t / "o/carry.md").read_text("utf-8")

    def test_only_safe_media_is_taken(self):
        up, jpg = "wp-content/uploads/2026/", b"\xff\xd8\xff" + b"\0" * 50
        xml, _ = self.carry({up + "ok.jpg": jpg, up + "bad.jpg": jpg + b"<?php eval($_POST[1]); ?>", up + "a.php": "<?php echo 1;", up + "a.php.jpg": jpg,
                             up + "fake.png": "x", up + "a.svg": "<svg/>", up + ".htaccess": "x", up + "js.pdf": b"%PDF-1.7 /JavaScript", up + "ok.pdf": b"%PDF-1.7"},
                            [("attachment", "inherit", "a", ""), ("attachment", "inherit", "b", "")],
                            [(1, "_wp_attached_file", "2026/ok.jpg"), (2, "_wp_attached_file", "2026/bad.jpg")])
        self.assertEqual(sorted(p.name for p in (self.t / "o/uploads").rglob("*") if p.is_file()), ["ok.jpg", "ok.pdf"])
        self.assertIn("uploads/2026/ok.jpg</wp:attachment_url>", xml)
        self.assertNotIn("bad.jpg", xml)

    def test_decomposed_names_match_the_db(self):
        nfd = unicodedata.normalize("NFD", "2026/ガ.jpg")
        self.carry({"wp-content/uploads/" + nfd: b"\xff\xd8\xff" + b"\0" * 50}, [("attachment", "inherit", "a", "")], [(1, "_wp_attached_file", "2026/ガ.jpg")])
        self.assertIn("画像などの登録 1", (self.t / "o/carry.md").read_text("utf-8"))

    def test_posts_are_cleaned_and_no_secrets(self):
        xml, md = self.carry({}, [
            ("post", "publish", "記事", '<p>本文</p><script src="https://evil.example/x.js"></script><img src="a.jpg" onerror="x()">'),
            ("post", "publish", "オンラインカジノ", '<a href="https://spam.example/">x</a>'),
            ("page", "publish", "申込", '[contact-form-7 id="1"]'), ("revision", "inherit", "旧版", "旧版の本文"), ("post", "trash", "捨", "捨てた本文"), ("product", "publish", "商品", "x")])
        ET.fromstring(xml)
        self.assertIn('<p>本文</p><img src="a.jpg" >', xml)
        for x in ("evil.example", "onerror", "旧版の本文", "捨てた本文", "bosslogin", "boss@", "SECRETVALUE"):
            self.assertNotIn(x, xml)
        self.assertEqual(xml.count("<wp:status>draft</wp:status>"), 1)
        self.assertIn("## プラグインの部品が入っているページ(1件)", md)
        self.assertIn("product", md)

    def test_cleaner(self):
        keep = ['<!-- wp:image {"id":5} --><figure><img src="a.jpg"/></figure><!-- /wp:image --><!--more-->', '<p>a < b、5" と it\'s</p>',
                '<iframe src="https://www.youtube.com/embed/x" allowfullscreen></iframe>', '<a href="https://a.example/?x=1&amp;y=2">l</a>']
        for x in keep:
            self.assertEqual(c.clean_html(x, lambda *a: None), (x, False))
        for x in ("<img src=x onerror=PWN() ", '<noscript><p title="</noscript><img src=x onerror=PWN()>">', "<scr<script>ipt>PWN()</script>", '<a href="java&#9;script:PWN()">x</a>',
                  "<svg/onload=PWN()>", "<!--><img src=x onerror=PWN()>-->", '<iframe srcdoc="<script>PWN()</script>"></iframe>', '<iframe src="https://www.youtube.com@e.example/"></iframe>'):
            p = c.StillActive()
            p.feed(c.clean_html(x, lambda *a: None)[0])
            self.assertFalse(p.bad, x)

    def test_broken_dump_writes_nothing(self):
        f = self.dump([("post", "publish", "a", "b")])
        f.write_text(f.read_text("utf-8").rstrip()[:-9], "utf-8")
        (self.t / "old").mkdir()
        with self.assertRaises(SystemExit):
            run("carry", self.t / "old", "--sql", f, "--prefix", "wp_", "--offline", "--out", self.t / "o")
        self.assertFalse((self.t / "o").exists())

    def test_preview_stops_before_doing_anything(self):
        for bad in (("--name", "Bad_Name", "--subdomain", "a"), ("--name", "shop", "--subdomain", "a.b")):
            with self.assertRaises(SystemExit):
                run("preview", self.t, "--sql", "x", "--out", self.t.parent / "never", *bad)
        with mock.patch("shutil.which", return_value="/usr/bin/docker"), mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="cleanmig-shop_db\n")) as m:
            with self.assertRaises(SystemExit) as e:
                run("preview", self.t / "x", "--sql", "x", "--name", "shop", "--subdomain", "acct.workers.dev", "--out", self.t / "o")
        self.assertIn("手元に残っています", str(e.exception))
        self.assertEqual(m.call_count, 1)


if __name__ == "__main__":
    unittest.main()
