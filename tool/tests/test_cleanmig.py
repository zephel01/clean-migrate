"""cleanmig の自動テスト。 python3 -m unittest discover -s tool/tests

改ざんの検出漏れを測る試験は、ここには含まない(README「分かっている限界」)。
"""
import contextlib
import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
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

    def test_account_is_pinned(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="")):
            run("deploy", self.site(), *self.ARGS, "--work", self.t / "w", "--account-id", "a" * 32)
        self.assertIn('accountId: "%s"' % ("a" * 32), next((self.t / "w").glob("release-*/cloudflare.config.ts")).read_text("utf-8"))
        with self.assertRaises(SystemExit):
            run("deploy", self.site(), *self.ARGS, "--work", self.t / "w2", "--account-id", "x")

    def test_apply_needs_typed_name(self):
        with mock.patch("subprocess.run", side_effect=AssertionError("実行した")), mock.patch("builtins.input", return_value="no"):
            self.assertEqual(run("deploy", self.site(), *self.ARGS, "--work", self.t / "w", "--apply")[0], 1)

    def test_aws_apply_order(self):
        calls = []
        outs = json.dumps([{"OutputKey": k, "OutputValue": k} for k in ("BucketName", "DistributionId", "DistributionDomain")])
        with mock.patch("subprocess.run", side_effect=lambda cmd, **k: calls.append(cmd) or mock.Mock(returncode=0, stdout=outs)):
            run("deploy", self.site(), *self.ARGS, "--target", "aws", "--cert-arn", "arn:aws:acm:us-east-1:123456789012:certificate/a", "--work", self.t / "w", "--apply", "--yes")
        self.assertEqual([x[3:5] for x in calls], [["cloudformation", "deploy"], ["cloudformation", "describe-stacks"], ["s3", "sync"], ["cloudfront", "create-invalidation"]])

    def test_public_url_must_be_explicit(self):
        with self.assertRaises(SystemExit):
            run("deploy", self.site(), "--name", "my-site", "--work", self.t / "w")


if __name__ == "__main__":
    unittest.main()
