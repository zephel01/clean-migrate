#!/usr/bin/env python3
"""cleanmig - 汚染を持ち込まない移転のための診断・書き出し・公開前検査・デプロイ。

  scan    WordPress / 静的サイトのファイル一式とDBダンプを診断する(読み取り専用)
  logs    アクセスログを読み、侵入の跡と、scan で見つけたファイルが使われた形跡を探す
  summary scan と logs の結果を1枚にまとめる
  check   scan、logs、summary、share を続けて行う
  share   ほかの人に見てもらうため、名前や連絡先を伏せた結果を作る
  export  手元の隔離環境で再構築したWordPressを静的ファイルへ書き出す
  dns     今のDNSを調べ、Cloudflareへ切り替える前に、メールが止まる形や写し漏れを知らせる
  cert    今の証明書の発行元、期限、入っている名前を調べる
  gate    公開するフォルダを検査し、問題があれば止める
  deploy  gate を通ったものだけを Cloudflare / AWS へ公開する(既定は予行)

Python 3.10+ の標準ライブラリだけで動く。診断対象のPHPは一切実行しない。
"""
import argparse
import datetime as dt
import gzip
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import platform
import posixpath
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, deque
from html.parser import HTMLParser
from pathlib import Path

VERSION = "0.2.0"
CF_CLI = "cf@1.4.0"
SEV = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
READ_LIMIT = 8 * 1024 * 1024
ZIP_LIMIT = 60 * 1024 * 1024
UA = "cleanmig/" + VERSION
UNVERIFIED = "公式と照合できない。内容の検査だけでは見逃しが多いため、旧サーバーから持ち込まず原本から入れ直す"
MEDIA_EXT = re.compile(r"\.(jpe?g|png|gif|webp|avif|bmp|ico|heic|pdf|mp[34]|m4[av]|mov|webm|ogg|wav|docx?|xlsx?|pptx?|csv|txt|vtt|css)$", re.I)

PHP_EXT = re.compile(r"\.(php\d?|phtml|phar|pht|phps|inc)(\.|$)", re.I)
SERVER_EXT = re.compile(r"\.(php\d?|phtml|phar|pht|phps|cgi|pl|py|rb|asp|aspx|jsp|sh|exe|dll|so)$", re.I)
# 画像やフォントの中に偶然現れる "<?=" を拾わないよう、後ろに読める文字が続くものだけを見る
PHP_TAG = re.compile(rb"<\?(?:php[\s/]|=\s*[$@\w(`'\"][\x20-\x7e\s]{7,})", re.I)

STRONG_PHP = [
    (re.compile(rb"\b(?:eval|assert)\s*\(\s*@?\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|strrev|\$_(?:GET|POST|REQUEST|COOKIE|SERVER))", re.I),
     "難読化した文字列、または外部入力をPHPとして実行"),
    (re.compile(rb"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*@?\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|base64_decode)", re.I),
     "外部入力をOSコマンドとして実行"),
    (re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,60}\]\s*\(", re.I), "外部入力を関数名として呼び出し"),
    (re.compile(rb"\b(?:include|require)(?:_once)?\s*\(?\s*@?\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I), "外部入力で指定したファイルを読み込み"),
    (re.compile(rb"\bfile_put_contents\s*\([^;]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)", re.I), "外部入力をファイルへ書き込み"),
    (re.compile(rb"(\$\w+)\s*=\s*@?\s*\$_(?:GET|POST|REQUEST|COOKIE)\b[^;]{0,100};.{0,400}?\b(?:eval|assert|system|shell_exec|passthru|popen|proc_open)\s*\(\s*@?\s*\1\b", re.I | re.S),
     "外部入力を変数経由でコードやコマンドとして実行"),
    (re.compile(rb"\b(?:array_map|array_filter|array_walk|usort|uasort|call_user_func(?:_array)?|register_shutdown_function)\s*\([^;]{0,120}?['\"](?:assert|system|exec|shell_exec|passthru|eval)['\"]", re.I),
     "コード実行の関数をコールバックとして呼び出し"),
    (re.compile(rb"\bpreg_replace\s*\(\s*(['\"])([^\w\s\\])(?:(?!\1).){0,200}?\2[a-z]*e[a-z]*\1\s*,", re.I), "preg_replace の e 修飾子によるコード実行"),
    (re.compile(rb"\b(?:FilesMan|WSO_VERSION|c99shell|r57shell|b374k)\b", re.I), "既知のWebシェルの名称"),
]
WEAK_PHP = [
    (re.compile(rb"\beval\s*\(", re.I), "eval の使用"),
    (re.compile(rb"(\$\w+)\s*=\s*(?:['\"]\w{1,12}['\"]\s*\.\s*)+['\"]\w{1,12}['\"]\s*;.{0,400}?\1\s*\(", re.S), "分割した文字列を関数名として呼び出し"),
    (re.compile(rb"(?:[;{}]|<\?php)\s*(?:echo|print|return|\$\w+\s*=)\s*@?\s*`[^`\r\n]{1,200}`", re.I), "バッククォートによるコマンド実行"),
    (re.compile(rb"\bfile_put_contents\s*\([^;]{0,200}base64_decode", re.I), "符号化されたデータをファイルへ書き込み"),
    (re.compile(rb"\bcreate_function\s*\(", re.I), "create_function の使用"),
    (re.compile(rb"[A-Za-z0-9+/]{1500,}={0,2}"), "1500文字を超える符号化文字列"),
    (re.compile(rb"(?:\\x[0-9a-f]{2}){40,}", re.I), "長い16進エスケープ文字列"),
]
JS_BAD = [
    (re.compile(rb"\beval\s*\(\s*(?:atob|unescape|String\.fromCharCode|decodeURIComponent)\s*\(", re.I), "難読化したJavaScriptの実行"),
    (re.compile(rb"String\.fromCharCode\s*\((?:\s*\d{1,3}\s*,){25,}", re.I), "文字コード列で隠したJavaScript"),
    (re.compile(rb"document\.write\s*\(\s*(?:atob|unescape)\s*\(", re.I), "難読化したHTMLの書き込み"),
]
SECRETS = [
    (re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"), "秘密鍵"),
    (re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "AWSアクセスキー"),
    (re.compile(rb"define\s*\(\s*['\"]DB_PASSWORD['\"]"), "wp-config.php のDBパスワード定義"),
]
SENSITIVE_NAME = re.compile(
    r"(\.(sql|sql\.gz|bak|old|orig|swp|log|pem|key|p12|pfx|env|ini|zip|tar|tgz|gz|7z|rar)$|^wp-config|^debug\.log$|~$)", re.I)
DROPINS = {"advanced-cache.php", "db.php", "db-error.php", "install.php", "maintenance.php", "object-cache.php",
           "php-error.php", "fatal-error-handler.php", "sunrise.php", "blog-deleted.php", "blog-inactive.php",
           "blog-suspended.php"}
SLUG = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
HOSTNAME = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


# ---- ランサムウェアの痕跡 ----
NOTE_NAME = re.compile(
    r"(how[_\- ]*to[_\- ]*(?:decrypt|restore|recover|unlock|get[_\- ]*back)|decrypt[_\- ]*(?:instruction|info|my|your|file|me)"
    r"|(?:restore|recover|unlock)[_\- ]*(?:my|your|all)?[_\- ]*(?:files|data)|ransom[_\- ]*note|read[_\- ]*me[_\- ]*(?:for|to)[_\- ]*(?:decrypt|restore|unlock|recover)"
    r"|files?[_\- ]*(?:are|been)?[_\- ]*encrypted)[^/]*\.(?:txt|html?|hta|php|md|rtf|url)$", re.I)
PAY = re.compile(rb"bitcoin|\bBTC\b|monero|\bXMR\b|tor browser|\.onion\b", re.I)
LOCK = re.compile("encrypted|decrypt|暗号化|復号".encode(), re.I)
MAGIC = {"jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",), "png": (b"\x89PNG",), "gif": (b"GIF8",), "pdf": (b"%PDF",),
         "webp": (b"RIFF",), "zip": (b"PK",), "docx": (b"PK",), "xlsx": (b"PK",), "pptx": (b"PK",), "woff": (b"wOFF",), "woff2": (b"wOF2",),
         "mp4": (), "mp3": ()}
KNOWN_MAGIC = tuple(m for v in MAGIC.values() for m in v) + (b"\x1f\x8b", b"BM", b"\x00\x00\x01\x00", b"II*\x00", b"MM\x00*", b"ID3", b"\xff\xfb")
TEXT_EXT = {"php", "css", "js", "html", "htm", "txt", "json", "xml", "svg", "md", "po", "csv", "sql", "scss", "yml", "yaml"}
PACKED_EXT = {"gz", "br", "zst", "xz", "bz2", "map", "webp", "avif", "bak", "old", "orig", "tmp", "part", "gpg", "asc", "sig"}


def entropy(b):
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values()) if n else 0.0


def looks_encrypted(ext, data):
    """拡張子から期待される中身ではなく、既知の形式でもなく、乱数のように見える。"""
    head = data[:65536]
    if len(head) < 512 or head.startswith(KNOWN_MAGIC) or head[4:8] == b"ftyp":
        return False
    return (ext in TEXT_EXT or MAGIC.get(ext)) and entropy(head) > (7.8 if len(head) >= 4096 else 7.2)


def check_ransom(rel, data, rep):
    name = rel.rsplit("/", 1)[-1].lower()
    parts = name.split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    if NOTE_NAME.search(name):
        rep.add("HIGH", "脅迫文", rel, "身代金の要求文によくあるファイル名")
    if ext in ("txt", "html", "htm", "hta", "php", "md", "") and len(data) < 200000:
        a, b = PAY.search(data), LOCK.search(data)
        if a and b:
            rep.add("HIGH", "脅迫文", rel, "暗号化と支払い手段の両方に触れた文章", around(data, b))
    if looks_encrypted(ext, data):
        rep.encrypted.append((rel, "." + ext, "中身"))
    elif len(parts) > 2 and ext not in PACKED_EXT and ext not in TEXT_EXT and ext not in MAGIC and (parts[-2] in TEXT_EXT or parts[-2] in MAGIC) \
            and len(data) >= 512 and not data.startswith(KNOWN_MAGIC) and entropy(data[:65536]) > 7.2:
        rep.encrypted.append((rel, "." + ext, "拡張子の追加"))


def summarize_ransom(rep):
    by = Counter(e for _, e, k in rep.encrypted if k == "拡張子の追加")
    total = len(rep.encrypted)
    for rel, e, kind in rep.encrypted[:20]:
        rep.add("HIGH" if total >= 5 else "MEDIUM", "暗号化の疑い", rel, "読めるはずの中身が乱数のようになっている" + ("(%s が付け足されている)" % e if kind != "中身" else ""))
    if total > 20:
        rep.add("HIGH", "暗号化の疑い", "全体", "同じ状態のファイルが合計 %d 個" % total, ", ".join("%s %d個" % x for x in by.most_common(3)))
    rep.checked.add("ランサムウェア")


def clamav(root, rep):
    exe = shutil.which("clamscan")
    if not exe:
        raise SystemExit("clamscan が見つかりません。ClamAVを入れるか、--clamav を外してください")
    ver = subprocess.run([exe, "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()
    r = subprocess.run([exe, "--recursive", "--infected", "--no-summary", "--stdout", "--max-filesize=100M", "--max-scansize=400M",
                        "--follow-dir-symlinks=0", "--follow-file-symlinks=0", str(root)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    if r.returncode not in (0, 1):
        rep.gap("ClamAVが正常に終わらなかった: " + clean(r.stderr or r.stdout))
        return
    rep.fact("ClamAV", ver)
    rep.checked.add("既知のマルウェア")
    for line in r.stdout.splitlines():
        m = re.match(r"(.*): (\S.*) FOUND$", line)
        if m:
            rep.add("HIGH", "既知のマルウェア", os.path.relpath(m.group(1), root), "ClamAVの定義に一致", m.group(2))


# ---- 使い続けたいテーマの検査票: 怪しいものを探すのではなく、悪用できる命令をすべて挙げる ----
_G = rb"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|\$GLOBALS|\$HTTP_RAW_POST_DATA|php://input"
REVIEW_PHP = [
    ("コードやコマンドの実行", rb"\b(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|dl)\s*\(|\bnew\s+Reflection|(?<![\w'\"\\])`[^`\r\n]{1,200}`"),
    ("変数を使った呼び出し", rb"\$\w+(?:\s*\[[^\]]*\]|->\w+)*\s*\(|\$\$\w|\$\{\s*['\"$]|\bnew\s+\$|::\s*\$\w+\s*\(|\)\s*\(\s*(?:\$|['\"])|\b(?:call_user_func|call_user_func_array|array_map|array_filter|array_walk|usort|uasort|uksort|register_shutdown_function|ob_start|forward_static_call|iterator_apply|preg_replace_callback)\s*\((?!\s*\))"),
    ("外部からの入力", _G + rb"|\bextract\s*\(|\bparse_str\s*\(|\bfilter_input\s*\(|\bgetallheaders\s*\("),
    ("文字列の復号や組み立て", rb"\b(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|strrev|chr|pack|openssl_decrypt|unserialize|maybe_unserialize)\s*\(|(?:\\x[0-9a-f]{2}){4,}|(?:\\[0-7]{2,3}){4,}"),
    ("ファイルの読み込み先が変わる", rb"\b(?:include|require)(?:_once)?\b(?!\s*\(?\s*(?:(?:__DIR__|dirname\s*\(\s*__FILE__\s*\)|ABSPATH|get_(?:template|stylesheet)_directory\s*\(\s*\)|get_(?:parent_)?theme_file_path\s*\()\s*\.?\s*)?['\"][\w./ -]+\.php['\"])"),
    ("ファイルの書き込みや削除", rb"\b(?:file_put_contents|fopen|fwrite|fputs|unlink|rename|copy|move_uploaded_file|chmod|mkdir|rmdir|symlink|touch|WP_Filesystem|put_contents)\s*\("),
    ("外部との通信", rb"\b(?:curl_\w+|wp_remote_\w+|wp_safe_remote_\w+|fsockopen|pfsockopen|stream_socket_client|stream_context_create|file_get_contents|readfile|gethostbyname|dns_get_record|mail|wp_mail|download_url)\s*\("),
    ("ユーザーや権限の操作", rb"\b(?:wp_insert_user|wp_create_user|wp_update_user|wp_set_password|wp_set_auth_cookie|wp_set_current_user|add_role|set_role|add_cap|grant_super_admin|register_new_user)\b"),
    ("DBや設定の書き換え", rb"\$wpdb\s*->\s*(?:query|insert|update|delete|replace)\b|\b(?:mysqli?_\w+|new\s+(?:PDO|mysqli))\b|\b(?:update_option|delete_option|update_site_option|activate_plugin|deactivate_plugins|wp_schedule_event|wp_schedule_single_event)\s*\("),
    ("転送や表示の隠ぺい", rb"\bheader\s*\(|\bwp_redirect\s*\(|\berror_reporting\s*\(\s*0|\bset_time_limit\s*\(|\bignore_user_abort\s*\(|HTTP_REFERER|HTTP_USER_AGENT|@\s*(?:include|require|eval|ini_set)"),
]
REVIEW_JS = [
    ("コードの実行や組み立て", rb"\beval\s*\(|\bnew\s+Function\b|\batob\s*\(|\bunescape\s*\(|fromCharCode|\bFunction\b|document\.write|set(?:Timeout|Interval)\s*\(\s*['\"]|(?:\\x[0-9a-f]{2}){4,}|\b_0x[0-9a-f]{3,}"),
    ("名前を隠した呼び出し", rb"\]\s*\(|\b(?:window|self|top|globalThis|this|document)\s*\["),
    ("スクリプトや枠の追加", rb"createElement\s*\(\s*['\"](?:script|iframe)|<script|<iframe|\.src\s*=|importScripts|\bimport\s*\("),
    ("外部との通信や転送", rb"\bfetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|(?:window|document|top|self)\.location|location\s*(?:\.href)?\s*=[^=]|location\.(?:replace|assign)|https?:\\?/\\?/(?!www\.w3\.org)|['\"]//[\w-]+\."),
    ("入力の読み取り", rb"document\.cookie|localStorage|addEventListener\s*\(\s*['\"](?:key\w+|submit|input)"),
]
REVIEW_ANY = [
    ("タグに書かれたスクリプト", rb"<[a-z][^<>]{0,400}?\son(?:error|load|click|mouse\w+|focus|blur|toggle|begin|animation\w+|pointer\w+|key\w+|submit|change|input)\s*=|javascript\s*:"),
    ("外部のCSSやCSS内の命令", rb"@import\s+(?:url\()?\s*['\"]?(?:https?:)?//|url\(\s*['\"]?(?:https?:)?//|\bexpression\s*\(|\bbehavior\s*:\s*url|-moz-binding"),
    ("外部スクリプトや枠", rb"<script[^>]+src\s*=\s*['\"]?(?:https?:)?//|<iframe|<object\b|<embed\b"),
    ("見えない文字", "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069]".encode()),
]
# 表示のための命令だけの許可リスト。ここにない命令は、危険と分かっていなくてもすべて検査票に載せる
SAFE_CALL = re.compile(r"""(?:
  if|elseif|while|for|foreach|switch|catch|function|fn|match|return|echo|print|and|or|xor|not|array|list|isset|unset|empty|exit|die|use|static|include|include_once|require|require_once
 |esc_\w+|sanitize_\w+|wp_kses\w*|absint|intval|floatval|boolval|strval|__|_e|_x|_ex|_n|_nx|_n_noop|number_format(?:_i18n)?|date_i18n|wp_date|gmdate|date|time|current_time|checked|selected|disabled
 |the_\w+|have_posts|have_comments|is_\w+|has_\w+|in_the_loop|comments_open|pings_open|comments_template|comment_form|post_password_required|post_class|body_class|language_attributes|bloginfo|wp_title|single_\w+_title|post_type_archive_title
 |get_(?:header|footer|sidebar|template_part|search_form|bloginfo|the_\w+|post|posts|pages|page|page_link|page_uri|post_\w+|permalink|theme_mod|theme_mods|theme_support|theme_file_\w+|parent_theme_file_\w+|template_directory\w*|stylesheet_\w+|template|stylesheet|option
     |term|terms|term_\w+|category|categories|category_link|tag|tags|tag_link|tax\w*|queried_\w+|query_var|search_query|search_link|day_link|month_link|year_link|locale|avatar\w*|author_\w+|next_\w+|previous_\w+|adjacent_\w+|attachment_\w+|attached_\w+|comments_\w+|comment_\w+|field|sub_field|custom_\w+|nav_menu_\w+|registered_\w+|object_vars|class|template_directory_uri|self_link|site_icon_url|background_\w+)
 |home_url|site_url|admin_url|network_home_url|content_url|includes_url|plugins_url|trailingslashit|untrailingslashit|add_query_arg|remove_query_arg|wp_login_url|wp_logout_url
 |wp_head|wp_footer|wp_body_open|wp_enqueue_\w+|wp_register_(?:style|script)|wp_dequeue_\w+|wp_deregister_\w+|wp_localize_script|wp_add_inline_\w+|wp_style_add_data|wp_script_add_data|wp_script_is|wp_style_is|wp_set_script_translations|add_editor_style
 |add_theme_support|remove_theme_support|add_post_type_support|add_image_size|set_post_thumbnail_size|register_nav_menus?|register_sidebar|dynamic_sidebar|wp_nav_menu|wp_page_menu|wp_list_\w+|wp_link_pages|wp_tag_cloud|load_(?:child_)?theme_textdomain|register_block_\w+|register_default_headers|register_post_type|register_taxonomy
 |add_action|add_filter|remove_action|remove_filter|do_action|apply_filters|did_action|doing_action|current_filter|add_shortcode|do_shortcode|shortcode_atts|do_blocks|parse_blocks|render_block|setup_postdata
 |paginate_\w+|posts_nav_link|previous_\w+|next_\w+|edit_\w+_link|human_time_diff|wp_get_\w+|wp_reset_\w+|wp_trim_\w+|wp_strip_all_tags|wp_parse_args|wp_unslash|wp_json_encode|wp_list_pluck|wp_is_\w+|wpautop|wptexturize|convert_\w+|rewind_posts|query_posts|locate_template|current_user_can|post_type_\w+|taxonomy_exists|term_exists|username_exists
 |function_exists|class_exists|method_exists|defined|define|constant|version_compare|count|sizeof|in_array|array_(?:key_exists|keys|values|merge|merge_recursive|replace|slice|splice|shift|unshift|pop|push|unique|reverse|search|sum|combine|fill|fill_keys|flip|diff\w*|intersect\w*|chunk|column|pad|rand|key_first|key_last|is_list)
 |sort|rsort|ksort|krsort|asort|arsort|shuffle|range|compact|current|key|next|prev|reset|end|implode|explode|join|sprintf|printf|vsprintf|vprintf|number_format|str_replace|str_ireplace|str_repeat|str_pad|str_contains|str_starts_with|str_ends_with|str_word_count|strlen|substr|substr_count|trim|ltrim|rtrim|strpos|stripos|strrpos|strstr|stristr|strcmp|strcasecmp|strtolower|strtoupper|ucfirst|lcfirst|ucwords|nl2br|htmlspecialchars|html_entity_decode|strip_tags|addslashes|stripslashes|wordwrap|urlencode|rawurlencode|http_build_query|parse_url|json_encode|json_decode|md5|uniqid
 |mb_(?:strlen|substr|strpos|strtolower|strtoupper|strimwidth|strwidth|internal_encoding)|preg_(?:match|match_all|split|quote|replace)|round|floor|ceil|min|max|abs|rand|mt_rand|wp_rand|fmod|pow|sqrt|gettype|settype|var_export|print_r|strtotime|mktime|checkdate|getdate|mysql2date|dirname|basename|pathinfo|file_exists|filemtime|spl_object_id|func_get_args|parent|self
)$""", re.X | re.I)
SAFE_CLASS = re.compile(r"^(?:self|static|parent|WP_Query|WP_Error|WP_Term_Query|WP_Comment_Query|WP_Theme_JSON\w*|WP_HTML_Tag_Processor|WP_HTML_Processor|WP_Customize_\w+|WP_Block_\w+|WP_Widget\w*|Walker\w*|stdClass|ArrayIterator|Date(?:Time\w*|Interval|Period)|Exception|InvalidArgumentException|Closure)$", re.I)
SECRET_HOOK = re.compile(rb"['\"](?:authenticate|wp_authenticate\w*|determine_current_user|check_password|user_has_cap|map_meta_cap|wp_login\w*|login_\w+|set_current_user|pre_option_\w+|option_active_plugins|all_plugins|pre_user_query|views_users|users_list_\w+|xmlrpc_\w+|rest_api_init|rest_authentication_errors|wp_ajax_\w+|admin_post_\w+|cron_schedules|template_redirect|pre_get_posts|posts_\w+|the_content\w*|robots_txt|wp_mail\w*|plugins_loaded|muplugins_loaded|shutdown|template_include)['\"]", re.I)
DANGER_WORD = re.compile(rb"['\"]\\?(?:assert|system|exec|shell_exec|passthru|eval|popen|proc_open|create_function|base64_decode|gzinflate|str_rot13|phpinfo|auto_prepend_file|auto_append_file)['\"]", re.I)

REVIEW_PHP, REVIEW_JS = ([(n, re.compile(x, re.I)) for n, x in v] for v in (REVIEW_PHP, REVIEW_JS))
REVIEW_ANY = [(n, re.compile(x.decode(), re.I)) for n, x in REVIEW_ANY]
SPAM = re.compile(
    r"\b(?:viagra|cialis|levitra|tramadol|payday loans?|online casino|casino bonus|slot gacor|judi online|togel|porn(?:hub)?|escort service|replica (?:watch|handbag|rolex)\w*|louis vuitton outlet|cheap nfl jerseys)\b"
    r"|オンラインカジノ|ブックメーカー.{0,6}入金|バイアグラ|シアリス|レビトラ|スーパーコピー|ブランドコピー|コピー時計|N級品|偽ブランド|出会い系|アダルト動画|無修正|即日融資|闇金|副業で月収", re.I)
URL_HOST = re.compile(r"(?:https?:)?\\?/\\?/((?:[a-z0-9-]+\.)+[a-z]{2,24})(?=[/:\"'\\\s?#)<]|$)", re.I)
COMMON_HOST = re.compile(r"(?:^|\.)(?:w3\.org|wordpress\.org|wordpress\.com|gmpg\.org|schema\.org|gnu\.org|php\.net|mozilla\.org|example\.(?:com|org|net))$", re.I)
CODE_EXT = (".php", ".phtml", ".inc", ".js", ".mjs", ".html", ".htm", ".css", ".json", ".svg", ".twig", ".txt", ".md", ".xml")


def php_code(data):
    """PHPのコメントだけを同じ行数の空白に置き換える。文字列の中は残す。"""
    rx = re.compile(rb"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|/\*.*?\*/|//[^\r\n]*?(?=\?>|[\r\n]|$)|#(?!\[)[^\r\n]*?(?=\?>|[\r\n]|$)", re.S)

    def sub(tag):
        body = rx.sub(lambda m: m.group() if m.group()[:1] in b"'\"" else b"\n" * m.group().count(b"\n"), tag.group())
        return body
    return re.sub(rb"<\?(?:php|=)?.*?(?:\?>|\Z)", sub, data, flags=re.S | re.I)


def php_only(data):
    return re.sub(rb"(\A|\?>).*?(<\?(?:php|=)?|\Z)", lambda m: b"\n" * m.group().count(b"\n") + b" ", data, flags=re.S | re.I)


def blank_strings(code):
    return re.sub(rb"<<<\s*(['\"]?)(\w+)\1\r?\n.*?\n\s*\2\b|'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"",
                  lambda m: b"''" + b"\n" * m.group().count(b"\n"), code, flags=re.S)


def review_calls(code, own):
    """許可リストにもテーマ自身の定義にもない関数・クラスの利用。"""
    src, out = blank_strings(code), []
    for m in re.finditer(rb"(?<![\w$>:])(\\?[A-Za-z_][\w\\]*)\s*\(", src):
        name = m.group(1).decode().rsplit("\\", 1)[-1]
        before = src[max(0, m.start() - 14):m.start()].rstrip()
        if before.endswith((b"->", b"::", b"function", b"new", b"#[")) or name.lower() in own or SAFE_CALL.match(name):
            continue
        out.append((src.count(b"\n", 0, m.start()) + 1, "許可リストにない命令", name + "("))
    for m in re.finditer(rb"\bnew\s+(\\?[A-Za-z_][\w\\]*)|(?<![\w$])(\\?[A-Za-z_][\w\\]*)\s*::\s*\w+\s*\(", src):
        name = (m.group(1) or m.group(2)).decode().rsplit("\\", 1)[-1]
        if name.lower() not in own and name.lower() != "class" and not SAFE_CLASS.match(name):
            out.append((src.count(b"\n", 0, m.start()) + 1, "許可リストにないクラス", clean(m.group())))
    return out


def defined_names(code):
    return {x.decode().lower() for x in re.findall(rb"\b(?:function\s+&?\s*|class\s+|interface\s+|trait\s+)([A-Za-z_]\w*)", blank_strings(code))}


def review_file(name, data, own=frozenset()):
    """[(行番号, 理由, 該当部分)]"""
    out, low = [], name.lower()
    is_php = bool(PHP_EXT.search(low)) or bool(PHP_TAG.search(data))

    def hits(rules, src, show):
        for why, rx in rules:
            last = 0
            for m in rx.finditer(src):
                raw = m.group()
                line = src.count("\n" if isinstance(src, str) else b"\n", 0, m.start()) + 1
                if line != last:
                    out.append((line, why, clean(src[max(0, m.start() - 15):m.end() + 50] if show else raw, 110)))
                last = line
    if is_php:
        code = php_only(php_code(data))
        hits(REVIEW_PHP, code, True)
        hits([("危険な命令の名前を文字列で持つ", DANGER_WORD), ("動作に割り込む登録", SECRET_HOOK)], code, True)
        listed = {(n, e) for n, _, e in out}
        out += [x for x in review_calls(code, own) if not any(n == x[0] and x[2].rstrip("(") in e for n, e in listed)]
    if low.endswith((".js", ".mjs")):
        hits(REVIEW_JS, data, True)
    elif b"<script" in data.lower():
        for m in re.finditer(rb"<script[^>]*>(.*?)</script>", data, re.S | re.I):
            base = data.count(b"\n", 0, m.start(1))
            n = len(out)
            hits(REVIEW_JS, m.group(1), True)
            out[n:] = [(x + base, w, e) for x, w, e in out[n:]]
    text = data.decode("utf-8", "replace")
    if not low.endswith((".txt", ".md")):
        seen = set()
        for m in URL_HOST.finditer(text if not is_php else php_code(data).decode("utf-8", "replace")):
            h = m.group(1).lower()
            if h not in seen and not COMMON_HOST.search(h):
                seen.add(h)
                out.append((m.string.count("\n", 0, m.start()) + 1, "外部の接続先", h))
    hits(REVIEW_ANY, text, True)
    hits([("スパムによくある言葉", SPAM)], text, True)
    if low.endswith(".svg"):
        hits([("画像の中のスクリプト", re.compile(rb"<script|\bon\w+\s*=|javascript:|<foreignObject", re.I))], data, True)
    if not low.endswith((".json", ".svg", ".min.js", ".min.css", ".css", ".txt", ".md")):
        for i, l in enumerate(data.split(b"\n"), 1):
            if len(l) > 3000:
                out.append((i, "異常に長い行", "%d 文字" % len(l)))
    return sorted(set(out))


def review_theme(base, rep):
    ok, look, other, own = [], [], [], set()
    files = list(walk(base, rep))
    for rel, p in files:
        if PHP_EXT.search(rel):
            own |= defined_names(php_only(php_code(read_file(p, rel, rep) or b"")))
    # テーマが危険な命令と同じ名前を定義していても、許可はしない
    own = {n for n in own if not DANGER_WORD.search(("'%s'" % n).encode())}
    for rel, p in files:
        if not rel.lower().endswith(CODE_EXT):
            data = read_file(p, rel, rep) or b""
            ext = rel.rsplit(".", 1)[-1].lower()
            sane = (MEDIA_EXT.search(rel) or ext in ("woff", "woff2", "ttf", "otf", "eot", "mo", "po", "pot")) and not PHP_TAG.search(data)
            (ok if sane else other).append(rel)
            continue
        data = read_file(p, rel, rep)
        if data is None or len(data) == READ_LIMIT:
            other.append(rel)
            continue
        h = review_file(rel, data, own)
        look.append((rel, digest(p, "sha256"), h)) if h else ok.append(rel)
    return ok, look, other


def review_markdown(title, res):
    esc = lambda x: re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", x)
    ok, look, other = res
    out = ["# 検査票: " + esc(title), "", "このテーマは公式と照合できません。使い続ける場合は、下の行を**すべて人が読んで**から持ち込みます。",
           "表示用と分かっている命令以外をすべて挙げているので、大半は正常な使い方です。作った人の原本があれば、読む前に差分を取るほうが確実です。", "",
           "| 区分 | ファイル数 |", "|---|---|", "| 挙げるものがなかった(安全の保証ではない。ざっと目を通す) | %d |" % len(ok), "| 読む必要がある | %d(計 %d 行) |" % (len(look), sum(len(h) for _, _, h in look)),
           "| 種類が分からない(原則持ち込まない) | %d |" % len(other), "", "確認した人:            日付:            ", ""]
    for rel, sha, h in sorted(look, key=lambda x: (-len({w for _, w, _ in x[2]}), x[0])):
        out += ["## " + esc(rel), "", "sha256: `%s`" % sha, "", "| 確認 | 行 | 理由 | 該当部分 |", "|---|---|---|---|"]
        out += ["| ☐ | %d | %s | %s |" % (n, w, esc(e)) for n, w, e in h] + [""]
    for t, v in (("種類が分からないファイル", other), ("挙げるものがなかったファイル", ok)):
        out += ["## " + t, ""] + (["- " + esc(clean(x, 300)) for x in v] or ["なし"]) + [""]
    return "\n".join(out)


def reinstall_markdown(rows):
    esc = lambda x: re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", clean(x))
    good = [x[0] for x in rows if x[3] == "公式から入れ直す"]
    out = ["# プラグインの入れ直し一覧", "", "旧サーバーからは**名前だけ**を使い、ファイルは持ち込みません。", "",
           "| フォルダ名 | 名前 | 旧サーバーの版 | 扱い | 補足 |", "|---|---|---|---|---|"] + ["| %s | %s | %s | %s | %s |" % tuple(map(esc, x)) for x in rows]
    if good:
        out += ["", "## 新しい環境で実行するコマンド", "", "入れるだけで、有効化は1つずつ動作を見ながら行います。使っていないものは消してから実行してください。", "",
                "```bash"] + ["wp plugin install %s" % g for g in good] + ["```"]
    return "\n".join(out) + "\n"


AREAS = ("本体", "プラグイン", "テーマ", "画像置き場", "サーバー設定", "DBと管理者", "ランサムウェア", "既知のマルウェア", "その他")


def area_of(f):
    c, w = f["category"], f["where"]
    if c in ("脅迫文", "暗号化の疑い"):
        return "ランサムウェア"
    if c == "既知のマルウェア":
        return c
    if c.startswith("DB") or c in ("管理者", "登録設定", "定期処理", "隠しリンク", "有効なプラグイン", "スパムによくある言葉"):
        return "DBと管理者"
    if c == "設定ファイル":
        return "サーバー設定"
    if w.startswith(("wp-content/plugins/", "wp-content/mu-plugins/")):
        return "プラグイン"
    if w.startswith("wp-content/themes/"):
        return "テーマ"
    if w.startswith("wp-content/uploads/"):
        return "画像置き場"
    return "本体" if c.startswith("本体") or w.startswith(("wp-admin/", "wp-includes/")) else "その他"


def clean(text, limit=160):
    """報告書へ載せる前に制御文字を落とし、長さを切る。"""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = text.encode("utf-8", "replace").decode("utf-8")
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+", " ", text).strip()
    return text if len(text) <= limit else text[:limit] + "…"


def mask_email(v):
    name, at, dom = v.partition("@")
    return (name[:2] + "***@" + dom) if at else v


class Report:
    def __init__(self, title, target):
        self.title, self.target = title, str(target)
        self.findings, self.gaps, self.facts, self.contacted = [], [], [], []
        self.notes = []  # 結果の読み方(言い切れないこと)
        self.reinstall, self.reviews = [], {}  # プラグインの入れ直し一覧 / テーマの検査票
        self.checked, self.encrypted = set(), []  # 実際に検査した領域 / 暗号化されたように見えるファイル

    def add(self, sev, category, where, message, evidence=""):
        self.findings.append({"severity": sev, "category": category, "where": clean(str(where), 300),
                              "message": clean(message, 300), "evidence": clean(evidence)})

    def gap(self, message):
        self.gaps.append(clean(message, 300))

    def fact(self, key, value):
        self.facts.append((key, clean(str(value), 400)))

    def counts(self):
        c = Counter(f["severity"] for f in self.findings)
        return {s: c.get(s, 0) for s in SEV}

    def exit_code(self):
        c = self.counts()
        return 1 if c["HIGH"] or c["MEDIUM"] else 2 if self.gaps else 0

    def verdict(self):
        c = self.counts()
        if c["HIGH"]:
            return "要対応の検出あり"
        if c["MEDIUM"]:
            return "人による確認が必要な検出あり"
        return "検出なし(未検査の項目あり)" if self.gaps else "検査した範囲では検出なし"

    def areas(self):
        """領域ごとの結論。検査していない領域を「検出なし」と書かない。"""
        if not self.checked:
            return {}
        worst = {}
        for f in self.findings:
            a = area_of(f)
            worst[a] = min(worst.get(a, 9), SEV[f["severity"]])
        text = {0: "痕跡の疑いあり", 1: "要確認"}
        return {a: text.get(worst.get(a), "検出なし" if a in self.checked or a in worst else "検査していない")
                for a in AREAS if a != "その他" or a in worst}

    def as_dict(self):
        return {"tool": "cleanmig", "version": VERSION, "title": self.title, "target": self.target,
                "created_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                "verdict": self.verdict(), "counts": self.counts(), "areas": self.areas(), "facts": dict(self.facts),
                "contacted_urls": self.contacted, "not_checked": self.gaps, "findings": sorted(self.findings, key=lambda f: SEV[f["severity"]])}

    def markdown(self):
        esc = lambda s: re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", s)
        d = self.as_dict()
        out = ["# " + self.title, "", "**判定: %s**" % d["verdict"], "",
               "検出がないことは、安全であることの保証ではありません。", "",
               "| 重要度 | 件数 |", "|---|---|"] + ["| %s | %d |" % kv for kv in d["counts"].items()]
        if d["areas"]:
            out += ["", "## 領域ごとの結論", "", "| 領域 | 結論 |", "|---|---|"] + ["| %s | %s |" % x for x in d["areas"].items()]
        out += ["", "## 対象", "", "- 作成日時: " + d["created_at"], "- 対象: " + esc(self.target)]
        out += ["- %s: %s" % (esc(k), esc(v)) for k, v in self.facts]
        out += ["", "## このツールが接続した先", "", "送ったのは下のURLだけです。サイトのファイルやDBの中身は送っていません。", ""]
        out += ["- " + esc(u) for u in self.contacted] or ["- なし(通信していません)"]
        out += ["", "## 検査できなかった項目", ""] + (["- " + esc(g) for g in self.gaps] or ["- なし"])
        if self.notes:
            out += ["", "## この結果から言い切れないこと", ""] + ["- " + n for n in self.notes]
        out += ["", "## 検出", ""]
        for s in SEV:
            rows = [f for f in d["findings"] if f["severity"] == s]
            if rows:
                out += ["### %s(%d件)" % (s, len(rows)), "", "| 種別 | 場所 | 内容 | 手がかり |", "|---|---|---|---|"]
                out += ["| %s | %s | %s | %s |" % tuple(esc(f[k]) for k in ("category", "where", "message", "evidence")) for f in rows]
                out.append("")
        if not self.findings:
            out.append("なし")
        return "\n".join(out) + "\n"

    def share_text(self):
        """Issueに貼るための要約。場所・名前・URL・IP・手がかりは入れない。"""
        kinds = Counter((f["severity"], f["category"]) for f in self.findings)
        out = ["cleanmig %s / Python %s / %s" % (VERSION, platform.python_version(), platform.system()), self.title, "判定: " + self.verdict()]
        wp = dict(self.facts).get("WordPress")
        if wp:
            out.append("WordPress: " + wp)
        out += ["%s: %s" % x for x in self.areas().items()]
        out += ["%s %s: %d" % (s, k, n) for (s, k), n in sorted(kinds.items(), key=lambda x: (SEV[x[0][0]], x[0][1]))]
        return "\n".join(out + ["未検査の項目: %d" % len(self.gaps)]) + "\n"


# ---------------------------------------------------------------- files

def walk(root, rep):
    """リンクをたどらずに通常ファイルだけを返す。"""
    def onerror(e):
        rep.gap("読めないフォルダ: %s" % os.path.relpath(e.filename, root))
    for base, dirs, files in os.walk(root, onerror=onerror, followlinks=False):
        dirs.sort()
        for d in list(dirs):
            p = Path(base, d)
            if p.is_symlink():
                dirs.remove(d)
                rep.add("MEDIUM", "リンク", p.relative_to(root).as_posix(), "フォルダへのシンボリックリンク(先は検査しない)", os.readlink(p))
        for f in sorted(files):
            p = Path(base, f)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                rep.add("MEDIUM", "リンク", rel, "シンボリックリンク(先は検査しない)", os.readlink(p))
            elif p.is_file():
                yield rel, p
            else:
                rep.gap("通常ファイルではないため未検査: " + rel)


def read_file(p, rel, rep):
    try:
        with open(p, "rb") as fh:
            data = fh.read(READ_LIMIT + 1)
    except OSError as e:
        rep.gap("読めないファイル: %s (%s)" % (rel, e.strerror))
        return None
    if len(data) > READ_LIMIT:
        rep.gap("8MiBを超えるため先頭だけを検査: " + rel)
        data = data[:READ_LIMIT]
    return data


def digest(p, algo):
    h = hashlib.new(algo)
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def around(data, m):
    """見つけた所から後ろだけ。手前を含めると、パスワードなどの端が切れて入り、伏せられなくなる。"""
    return data[m.start():m.end() + 60]


def check_php(rel, data, rep):
    hit = False
    for rx, msg in STRONG_PHP:
        m = rx.search(data)
        if m:
            rep.add("HIGH", "不審なPHP", "%s:%d" % (rel, data.count(b"\n", 0, m.start()) + 1), msg, around(data, m))
            hit = True
    if not hit:
        for rx, msg in WEAK_PHP:
            m = rx.search(data)
            if m:
                rep.add("MEDIUM", "要確認のPHP", "%s:%d" % (rel, data.count(b"\n", 0, m.start()) + 1), msg, around(data, m))
                hit = True
                break
    return hit


def check_js(rel, data, rep, category="不審なJavaScript"):
    for rx, msg in JS_BAD:
        m = rx.search(data)
        if m:
            rep.add("HIGH", category, rel, msg, around(data, m))


def check_config_file(rel, data, rep):
    name = rel.rsplit("/", 1)[-1].lower()
    m = re.search(rb"auto_(?:prepend|append)_file[^\r\n]*", data, re.I)
    if m and name in (".htaccess", ".user.ini", "php.ini"):
        rep.add("HIGH", "設定ファイル", rel, "すべてのPHPに別ファイルを読み込ませる設定(正規のWAF製品でも使う)", m.group())
    if name == ".htaccess":
        m = re.search(rb"(?:AddHandler|AddType|SetHandler)[^\r\n]*php[^\r\n]*", data, re.I)
        if m:
            in_up = "/uploads/" in "/" + rel
            rep.add("HIGH" if in_up else "INFO", "設定ファイル", rel, "拡張子とPHP実行の対応を変える設定", m.group())
        m = re.search(rb"Rewrite(?:Cond|Rule)[^\r\n]*(?:HTTP_REFERER|HTTP_USER_AGENT)[^\r\n]*(?:google|yahoo|bing)[^\r\n]*", data, re.I)
        if m:
            rep.add("HIGH", "設定ファイル", rel, "検索エンジン経由の訪問者だけを振り分ける設定", m.group())


class Checksums:
    """WordPress.org の公式チェックサム。取得したものは cache に残す。"""

    def __init__(self, cache=None, offline=False):
        self.cache, self.offline = Path(cache) if cache else None, offline
        self.contacted = []  # 実際に接続したURL。レポートにそのまま載せる

    def _get(self, key, url):
        f = self.cache / (key + ".json") if self.cache else None
        if f and f.is_file():
            return json.loads(f.read_text("utf-8"))
        if self.offline:
            return None
        self.contacted.append(url)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
                data = json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError):
            return None
        if f:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps(data), "utf-8")
        return data

    def core(self, version, locale):
        q = urllib.parse.urlencode({"version": version, "locale": locale})
        d = self._get("core-%s-%s" % (version, locale), "https://api.wordpress.org/core/checksums/1.0/?" + q)
        c = (d or {}).get("checksums")
        return c if isinstance(c, dict) and c else None

    def plugin_status(self, slug):
        """公式ディレクトリでの扱い。{"closed": bool, "reason": str, "version": str} または None。"""
        if not SLUG.match(slug) or ".." in slug:
            return None
        f = self.cache / ("status-%s.json" % slug) if self.cache else None
        if self.offline:
            return json.loads(f.read_text("utf-8")) if f and f.is_file() else None
        q = urllib.parse.urlencode({"action": "plugin_information", "request[slug]": slug, "request[fields][sections]": 0,
                                    "request[fields][versions]": 0, "request[fields][reviews]": 0})
        url = "https://api.wordpress.org/plugins/info/1.2/?" + q
        self.contacted.append(url)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
                d = json.loads(r.read())
        except urllib.error.HTTPError as e:  # 配布停止は404と一緒に理由が返る
            try:
                d = json.loads(e.read())
            except ValueError:
                return None
        except (urllib.error.URLError, OSError, ValueError):
            return None
        if not isinstance(d, dict):
            return None
        st = {"closed": bool(d.get("closed")), "reason": str(d.get("reason") or ""), "text": str(d.get("reason_text") or "理由の記載なし"),
              "version": str(d.get("version") or "")}
        if f:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps(st), "utf-8")
        return st

    def theme(self, slug, version):
        """テーマにはチェックサムの配布がないので、公式のzipを取り、展開せずにハッシュだけを取る。"""
        if not (SLUG.match(slug) and SLUG.match(version)) or ".." in slug + version:
            return None
        f = self.cache / ("theme-%s-%s.json" % (slug, version)) if self.cache else None
        if f and f.is_file():
            return json.loads(f.read_text("utf-8")).get("files")
        if self.offline:
            return None
        url = "https://downloads.wordpress.org/theme/%s.%s.zip" % (slug, version)
        self.contacted.append(url)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=60) as r:
                raw = r.read(ZIP_LIMIT + 1)
            if len(raw) > ZIP_LIMIT:
                return None
            files = {}
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                if sum(i.file_size for i in z.infolist()) > 10 * ZIP_LIMIT:
                    return None
                for i in z.infolist():
                    if not i.is_dir() and i.filename.startswith(slug + "/"):
                        files[i.filename[len(slug) + 1:]] = {"sha256": hashlib.sha256(z.read(i)).hexdigest()}
        except (urllib.error.URLError, OSError, ValueError, zipfile.BadZipFile):
            return None
        if f and files:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({"files": files}), "utf-8")
        return files or None

    def plugin(self, slug, version):
        if not (SLUG.match(slug) and SLUG.match(version)) or ".." in slug + version:
            return None
        d = self._get("plugin-%s-%s" % (slug, version),
                      "https://downloads.wordpress.org/plugin-checksums/%s/%s.json" % (slug, version))
        c = (d or {}).get("files")
        return c if isinstance(c, dict) and c else None


def header(data, name):
    m = re.search(rb"^[ \t/*#@]*" + name + rb":([^\r\n]*)", data[:8192], re.I | re.M)
    return clean(m.group(1).split(b"*/")[0], 80) if m else ""


def plugin_index(root):
    """{フォルダ名またはファイル名: (名称, 版, 主ファイル)}"""
    found, base = {}, root / "wp-content/plugins"
    if not base.is_dir() or base.is_symlink():
        return found
    for e in sorted(base.iterdir()):
        if e.is_symlink():
            continue
        files = sorted(e.glob("*.php")) if e.is_dir() else [e] if e.suffix == ".php" else []
        for f in files:
            if f.is_symlink() or not f.is_file():
                continue
            try:
                with open(f, "rb") as fh:
                    head = fh.read(8192)
            except OSError:
                continue
            if header(head, b"Plugin Name"):
                found[e.name] = (header(head, b"Plugin Name"), header(head, b"Version"), f.relative_to(base).as_posix())
                break
    return found


def scan_wordpress(root, rep, sums, review_also=()):
    vtext = (root / "wp-includes/version.php").read_bytes()[:READ_LIMIT]
    get = lambda n: (re.search(rb"\$" + n + rb"\s*=\s*['\"]([\w.+-]{1,40})['\"]", vtext) or [None, b""])[1].decode()
    version, locale = get(b"wp_version"), get(b"wp_local_package") or "en_US"
    rep.fact("WordPress", "%s (%s)" % (version or "不明", locale))
    core = sums.core(version, locale) if version else None
    if core is None:
        rep.gap("本体のチェックサムを取得できず、改変の有無を照合していない(版 %s)" % (version or "不明"))
    verified, seen_core = set(), set()

    plugins, pfiles = plugin_index(root), {}
    for folder, (name, ver, _main) in plugins.items():
        st = sums.plugin_status(folder) if (root / "wp-content/plugins" / folder).is_dir() else None
        if st and st["closed"]:
            rep.add("HIGH" if "security" in st["reason"] else "MEDIUM", "配布停止のプラグイン", "wp-content/plugins/" + folder,
                    "公式が配布を止めている。入れ直さず代わりを探す", st["text"])
        elif st and st["version"] and ver and st["version"] != ver:
            rep.add("INFO", "古いプラグイン", "wp-content/plugins/" + folder, "公式の最新版と版が違う", "%s → %s" % (ver, st["version"]))
        is_dir = (root / "wp-content/plugins" / folder).is_dir()
        if folder != "hello.php":
            rep.reinstall.append((folder, name, ver) + (
                ("代わりを探す", "公式が配布停止: " + st["text"]) if st and st["closed"]
                else ("公式から入れ直す", "最新版 " + st["version"]) if st and st["version"]
                else ("状態を確認する", "公式に問い合わせていない(--offline)") if sums.offline
                else ("購入元か制作者の原本から入れる", "公式ディレクトリにない" if is_dir else "単体ファイルのプラグイン")))
        files = sums.plugin(folder, ver) if ver and (root / "wp-content/plugins" / folder).is_dir() else None
        alone = root / "wp-content/plugins" / folder
        if files is None and core and alone.is_file() and digest(alone, "md5") == core.get("wp-content/plugins/" + folder):
            continue  # 本体同梱の単体プラグイン(hello.php)
        if files is None:
            rep.gap("プラグインを公式と照合できない(有償・独自・配布終了など): %s %s" % (folder, ver))
            rep.add("MEDIUM", "照合できないコード", "wp-content/plugins/" + folder, UNVERIFIED, ver)
        else:
            pfiles[folder] = files
    rep.fact("プラグイン", "%d個(うち公式と照合 %d個)" % (len(plugins), len(pfiles)))
    themes = sorted(p.name for p in (root / "wp-content/themes").glob("*") if p.is_dir()) if (root / "wp-content/themes").is_dir() else []
    rep.fact("テーマ", ", ".join(themes) or "なし")
    tfiles = {}
    for t in themes:
        css = root / "wp-content/themes" / t / "style.css"
        head = css.read_bytes()[:8192] if css.is_file() and not css.is_symlink() else b""
        ver = header(head, b"Version")
        # 本体に同梱のテーマは、版が同じなら本体のチェックサムで照合できる
        pre = "wp-content/themes/%s/" % t
        bundled = {k[len(pre):]: {"md5": v} for k, v in (core or {}).items() if k.startswith(pre)}
        if bundled and hashlib.md5(css.read_bytes()).hexdigest() == bundled.get("style.css", {}).get("md5"):
            tfiles[t] = bundled
            continue
        files = sums.theme(t, ver) if ver else None
        if files is None:
            rep.gap("テーマを公式と照合できない(有償・独自・子テーマなど): %s %s" % (t, ver))
            rep.reviews[t] = review_theme(root / "wp-content/themes" / t, rep)
            rep.add("MEDIUM", "照合できないコード", "wp-content/themes/" + t, "公式と照合できない。原本から入れ直すか、検査票 review-%s.md の全行を人が確認してから使う" % t,
                    "読む必要のあるファイル %d 個" % len(rep.reviews[t][1]))
        else:
            tfiles[t] = files

    total = 0
    for rel, p in walk(root, rep):
        total += 1
        parts, is_verified = rel.split("/"), False
        try:
            if not rel.startswith("wp-content/") and core is not None:
                if rel in core:
                    seen_core.add(rel)
                    is_verified = digest(p, "md5") == core[rel]
                    if not is_verified:
                        sev = "INFO" if rel in ("readme.html", "license.txt") else "HIGH"
                        rep.add(sev, "本体の改変", rel, "公式配布物と内容が異なる")
                elif parts[0] in ("wp-admin", "wp-includes"):
                    rep.add("HIGH", "本体に余分なファイル", rel, "公式配布物に存在しないファイル")
                elif PHP_EXT.search(parts[-1]) and rel != "wp-config.php":
                    rep.add("MEDIUM", "本体に余分なファイル", rel, "公式配布物にないPHP(用途の確認が必要)")
            elif len(parts) > 3 and parts[0] == "wp-content" and parts[2] in {"plugins": pfiles, "themes": tfiles}.get(parts[1], {}):
                kind = "プラグイン" if parts[1] == "plugins" else "テーマ"
                want, sub = (pfiles if parts[1] == "plugins" else tfiles)[parts[2]], "/".join(parts[3:])
                if sub in want:
                    w = want[sub]
                    algo = "sha256" if "sha256" in w else "md5"
                    ok = w[algo] if isinstance(w[algo], list) else [w[algo]]
                    is_verified = digest(p, algo) in ok
                    if not is_verified:
                        sev = "INFO" if sub.lower() in ("readme.txt", "readme.md", "changelog.txt") else "HIGH"
                        rep.add(sev, kind + "の改変", rel, "公式配布物と内容が異なる")
                else:
                    rep.add("HIGH" if PHP_EXT.search(parts[-1]) else "MEDIUM", kind + "に余分なファイル", rel, "公式配布物に存在しないファイル")
        except OSError as e:
            rep.gap("読めないファイル: %s (%s)" % (rel, e.strerror))
            continue
        if not is_verified and core is not None and rel.startswith("wp-content/") and rel in core:
            is_verified = digest(p, "md5") == core[rel]  # 同梱テーマ等。版が違うだけのことがあるので不一致は検出にしない
        if is_verified:
            verified.add(rel)
            continue
        scan_content(rel, p, rep, wordpress=True)

    if core is not None:
        lost = sorted(k for k in core if not k.startswith("wp-content/") and k not in seen_core and k not in ("readme.html", "license.txt", "wp-config-sample.php"))
        if len(lost) > 20:
            rep.add("MEDIUM", "本体の欠落", "全体", "公式配布物にあるファイルが%d個ない。コピーの取り漏れの可能性がある" % len(lost), ", ".join(lost[:3]) + " など")
            rep.gap("本体のファイルが%d個足りない。取り漏れなら、ほかの場所も足りないおそれがあるので、取り直してから調べる" % len(lost))
        else:
            for rel in lost:
                rep.add("MEDIUM", "本体の欠落", rel, "公式配布物にあるファイルがない")
    rep.fact("ファイル", "%d個(うち公式と一致 %d個)" % (total, len(verified)))
    for t in review_also:
        if t in themes and t not in rep.reviews:
            rep.reviews[t] = review_theme(root / "wp-content/themes" / t, rep)
    summarize_ransom(rep)
    rep.checked |= {"プラグイン", "テーマ", "画像置き場", "サーバー設定"} | ({"本体"} if core is not None else set())
    return plugins


def scan_content(rel, p, rep, wordpress):
    name = rel.rsplit("/", 1)[-1]
    data = read_file(p, rel, rep)
    if data is None:
        return
    check_ransom(rel, data, rep)
    in_up = rel.startswith("wp-content/uploads/")
    is_php = bool(PHP_EXT.search(name))
    tag = PHP_TAG.search(data)
    if in_up and is_php:
        silent = re.sub(rb"<\?php|\?>|//[^\r\n]*|/\*.*?\*/|\s+", b"", data, flags=re.S) == b""
        rep.add("INFO" if silent and name == "index.php" else "HIGH", "uploads内のPHP", rel,
                "中身のないindex.php" if silent and name == "index.php" else "画像置き場に実行できるファイルがある")
    elif in_up and name.lower() == ".htaccess":
        out = re.search(rb"(?:Rewrite(?:Rule|Cond)|Redirect\w*)[^\r\n]*https?://[^\r\n]*", data, re.I)
        rep.add("HIGH" if out else "MEDIUM", "uploads内の設定", rel, "別サイトへ転送する設定" if out else "画像置き場の設定ファイル(新環境へ持ち込まない)", out.group() if out else "")
    elif in_up and name.lower().endswith((".svg", ".svgz")):
        act = re.search(rb"<script|\bon\w+\s*=|javascript:|<foreignObject", data, re.I)
        rep.add("HIGH" if act else "INFO", "SVG", rel, "画像の中にスクリプトがある" if act else "SVG(中身を見て必要なものだけ移す)", around(data, act) if act else "")
    elif in_up and not MEDIA_EXT.search(name) and not name.lower().endswith((".html", ".json")):
        rep.add("MEDIUM", "uploads内のその他", rel, "画像・文書以外のファイル(新環境へ持ち込まない)")
    if tag and not is_php and not name.lower().endswith((".txt", ".md", ".html", ".htm", ".js", ".css", ".json", ".xml", ".po", ".pot", ".stub", ".tpl")):
        media = re.search(r"\.(jpe?g|png|gif|webp|avif|bmp|ico|svg|woff2?|ttf|otf|eot|pdf|mp[34]|zip|gz|dat|bin)$", name, re.I)
        rep.add("HIGH" if media or in_up else "MEDIUM", "偽装ファイル", rel, "PHP以外の拡張子のファイルにPHPコードがある", around(data, tag))
    if is_php or tag:
        check_php(rel, data, rep)
    if name.lower().endswith((".js", ".html", ".htm")) or is_php:
        check_js(rel, data, rep)
    if name.lower() in (".htaccess", ".user.ini", "php.ini"):
        check_config_file(rel, data, rep)
    if wordpress and rel.startswith("wp-content/mu-plugins/") and rel.count("/") == 2 and is_php:
        rep.add("MEDIUM", "必ず動くプラグイン", rel, "mu-plugins は管理画面で停止できない(用途の確認が必要)")
    if wordpress and rel.startswith("wp-content/") and rel.count("/") == 1 and name in DROPINS:
        rep.add("MEDIUM", "ドロップイン", rel, "本体の動作を置き換えるファイル(用途の確認が必要)")
    if not is_php and SENSITIVE_NAME.search(name) and name.lower() not in (".user.ini", "php.ini"):
        rep.add("MEDIUM", "放置ファイル", rel, "バックアップ・ログ・鍵などの可能性(公開領域に置かない)")


def scan_static(root, rep):
    rep.fact("種類", "静的サイト(WordPress本体は見つからない)")
    rep.gap("静的サイトには照合できる公式配布物がない。制作時の原本があれば差分を取ること")
    n, hosts = 0, Counter()
    for rel, p in walk(root, rep):
        n += 1
        if SERVER_EXT.search(rel):
            rep.add("MEDIUM", "サーバー側プログラム", rel, "静的配信では動かないプログラム(用途の確認が必要)")
        scan_content(rel, p, rep, wordpress=False)
        if rel.lower().endswith((".html", ".htm")):
            hosts.update(external_hosts(read_file(p, rel, rep) or b"")[0])
    rep.fact("ファイル", "%d個" % n)
    summarize_ransom(rep)
    rep.checked.add("サーバー設定")
    for h, c in sorted(hosts.items()):
        rep.add("MEDIUM", "外部スクリプト", h, "%d箇所で読み込み(心当たりの確認が必要)" % c)


# ---------------------------------------------------------------- SQL dump

STR = re.compile(rb"'([^'\\]*(?:(?:\\.|'')[^'\\]*)*)'", re.S)
ESC = {b"0": b"\0", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"Z": b"\x1a", b"b": b"\b"}
SKIP = re.compile(rb"(?:\s+|--[^\n]*(?:\n|$)|#[^\n]*(?:\n|$)|/\*(?!!).*?\*/)+", re.S)
STMT = re.compile(rb"(?:[^;'\"`]+|'[^'\\]*(?:(?:\\.|'')[^'\\]*)*'|\"[^\"\\]*(?:(?:\\.|\"\")[^\"\\]*)*\"|`[^`]*`)*", re.S)
INSERT = re.compile(rb"(?:INSERT|REPLACE)\s+(?:IGNORE\s+)?INTO\s+`?([\w$-]+)`?\s*(\([^)]*\))?\s*VALUES\s*", re.I)


def unescape_sql(b):
    return re.sub(rb"\\(.)|''", lambda m: b"'" if m.group(1) is None else ESC.get(m.group(1), m.group(1)), b, flags=re.S)


def parse_dump(data):
    """(テーブル名, {列: 値}) と、("!", 種別, 本文) を順に返す。途切れていれば ValueError。"""
    cols, i, n = {}, 0, len(data)
    while i < n:
        m = SKIP.match(data, i)
        if m:
            i = m.end()
            continue
        m = INSERT.match(data, i)
        if m:
            table, names = m.group(1).decode("latin-1"), m.group(2)
            keys = [c.strip(b" `\r\n\t").decode("latin-1") for c in names[1:-1].split(b",")] if names else cols.get(table)
            i = m.end()
            while True:
                if data[i:i + 1] != b"(":
                    raise ValueError("INSERT文を読めない(%d バイト目)" % i)
                row, i = [], i + 1
                while True:
                    while data[i:i + 1].isspace():
                        i += 1
                    pre = re.compile(rb"_\w+\s*(?=')").match(data, i)
                    if pre:
                        i = pre.end()
                    s = STR.match(data, i)
                    if s:
                        row.append(unescape_sql(s.group(1)))
                        i = s.end()
                    else:
                        t = re.compile(rb"[^,()']*(?:\([^()]*\))?").match(data, i)
                        raw = t.group().strip()
                        if re.fullmatch(rb"0x(?:[0-9a-fA-F]{2})+", raw):
                            raw = bytes.fromhex(raw[2:].decode())
                        row.append(None if raw.upper() == b"NULL" else raw)
                        i = t.end()
                    while data[i:i + 1].isspace():
                        i += 1
                    c, i = data[i:i + 1], i + 1
                    if c == b")":
                        break
                    if c != b",":
                        raise ValueError("ダンプが途中で切れているか、形式が想定外(%d バイト目)" % i)
                k = keys if keys and len(keys) == len(row) else [str(x) for x in range(len(row))]
                yield table, dict(zip(k, row))
                while data[i:i + 1].isspace():
                    i += 1
                c, i = data[i:i + 1], i + 1
                if c == b",":
                    while data[i:i + 1].isspace():
                        i += 1
                    continue
                if c == b";":
                    break
                if data[i - 1:i + 1].upper() == b"ON":
                    i = STMT.match(data, i).end() + 1
                    break
                raise ValueError("ダンプが途中で切れているか、形式が想定外(%d バイト目)" % i)
            continue
        end = STMT.match(data, i).end()
        text = data[i:end]
        if end < n and data[end:end + 1] != b";":
            raise ValueError("閉じていない引用符がある(%d バイト目)" % end)
        c = re.match(rb"\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?`?([\w$-]+)`?\s*\((.*)", text, re.I | re.S)
        if c:
            cols[c.group(1).decode("latin-1")] = [x.decode("latin-1") for x in re.findall(rb"^\s*`([^`]+)`\s", c.group(2), re.M)]
        x = re.search(rb"\bCREATE\s*(?:(?:DEFINER\s*=\s*[^\s*]+|\*/|/\*!\d+)\s*)*(TRIGGER|EVENT|PROCEDURE|FUNCTION)\b[^\n]*", text, re.I)
        if x:
            yield "!", {"kind": x.group(1).decode(), "text": x.group()}
        i = end + 1


def scan_db(path, rep, plugins=None, prefix=None):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rb") as fh:
        data = fh.read()
    users, admins, seen, opts = {}, {}, Counter(), {}
    script_hosts = Counter()
    try:
        for table, row in parse_dump(data):
            if table == "!":
                rep.add("HIGH", "DBの自動処理", row["kind"], "WordPress標準にはないDB側の自動処理", row["text"])
                continue
            seen[table] += 1
            g = lambda k: (row.get(k) or b"")
            if table.endswith("usermeta"):
                if g("meta_key").endswith(b"capabilities") and re.search(rb's:13:"administrator";b:1', g("meta_value")):
                    admins[g("user_id")] = table
            elif table.endswith("users") and "user_login" in row:
                users[g("ID")] = (g("user_login").decode("utf-8", "replace"), g("user_email").decode("utf-8", "replace"),
                                  g("user_registered").decode("latin-1"))
            elif table.endswith("options") and "option_name" in row:
                name = g("option_name").decode("utf-8", "replace")
                if name in ("siteurl", "home", "users_can_register", "default_role", "active_plugins", "cron", "template", "stylesheet"):
                    opts[name] = g("option_value")
            where = "%s %s" % (table, next((k + "=" + clean(row[k] or b"", 40) for k in ("ID", "option_name", "meta_id", "umeta_id", "comment_ID", "id") if k in row), ""))
            is_comment = table.endswith(("comments", "commentmeta"))
            for v in row.values():
                if not v or len(v) < 12:
                    continue
                for rx, msg in STRONG_PHP[:-1]:
                    m = rx.search(v)
                    if m:
                        rep.add("HIGH", "DB内のPHP", where, msg, around(v, m))
                        break
                check_js(where, v, rep, "DB内のJavaScript")
                if is_comment:
                    continue
                m = SPAM.search(v.decode("utf-8", "replace")) if len(v) < 2000000 else None
                if m:
                    rep.add("MEDIUM", "スパムによくある言葉", where, "改ざんで差し込まれやすい言葉(正規の記事なら問題ない)", m.group())
                if b"<" in v:
                    hosts, frames = external_hosts(v)
                    script_hosts.update((h, where) for h in hosts)
                    for h in frames:
                        rep.add("INFO", "DB内のiframe", where, "外部ページの埋め込み", h)
                    m = re.search(rb"<(?:div|span|p)[^>]{0,200}(?:display\s*:\s*none|left\s*:\s*-\d{3,}px|font-size\s*:\s*0)[^>]*>(?:(?!</(?:div|span|p)>).){0,400}<a\s[^>]*https?://", v, re.I | re.S)
                    if m:
                        rep.add("HIGH", "隠しリンク", where, "見えない要素の中に外部リンクがある", v[v.lower().rindex(b"<a", m.start(), m.end()):m.end() + 60])
        rep.checked.add("DBと管理者")
    except ValueError as e:
        rep.gap("DBダンプの検査が途中で止まった: %s" % e)
    by = {}
    for (h, where), c in script_hosts.items():
        by.setdefault(h, []).append(where)
    for h, w in sorted(by.items()):
        rep.add("MEDIUM", "DB内の外部スクリプト", h, "%d件のデータで読み込み(心当たりの確認が必要)" % len(w), ", ".join(w[:3]))
    rep.fact("DB", "%d表 %d行" % (len(seen), sum(seen.values())))
    for need in ("users", "usermeta", "options", "posts"):
        if not any(t.endswith(need) for t in seen):
            rep.gap("DBダンプに %s 表のデータがない" % need)
    today = dt.date.today()
    for uid, _t in sorted(admins.items()):
        u = users.get(uid)
        if not u:
            rep.add("HIGH", "管理者", "ID=" + clean(uid), "ユーザー一覧に存在しない管理者権限")
            continue
        try:
            recent = (today - dt.date.fromisoformat(u[2][:10])).days <= 90
        except ValueError:
            recent = True
        rep.add("MEDIUM" if recent else "INFO", "管理者", u[0], "管理者。本人の確認が必要" + ("(登録日が直近90日以内、または不正)" if recent else ""),
                "%s 登録 %s" % (mask_email(u[1]), u[2]))
    if opts.get("users_can_register") == b"1" and opts.get("default_role") in (b"administrator", b"editor"):
        rep.add("HIGH", "登録設定", "options", "誰でも高い権限で登録できる設定", opts["default_role"])
    for k in ("siteurl", "home"):
        if k in opts:
            rep.fact(k, clean(opts[k]))
    if plugins is not None and "active_plugins" in opts:
        have = {m for _, _, m in plugins.values()}
        for ap in re.findall(rb's:\d+:"([^"]+\.php)"', opts["active_plugins"]):
            a = ap.decode("utf-8", "replace")
            if a not in have:
                rep.add("MEDIUM", "有効なプラグイン", a, "DBでは有効だがファイルに見当たらない")
    if "cron" in opts:
        hooks = set(re.findall(rb'i:\d{9,11};a:\d+:\{s:\d+:"([^"]+)"', opts["cron"])) | set(re.findall(rb'\}\}s:\d+:"([^"]+)";a:\d+:\{s:32:', opts["cron"]))
        known = re.compile(rb"^(wp_|delete_expired_transients|recovery_mode_|do_pings|importer_|publish_future_post|action_scheduler)")
        for h in sorted(hooks):
            if not known.match(h):
                rep.add("MEDIUM", "定期処理", h.decode("utf-8", "replace"), "本体標準ではない定期処理(どのプラグインのものか確認)")


def cmd_scan(a):
    root = Path(a.root).resolve() if a.root else None
    if not root and not a.sql:
        raise SystemExit("診断するフォルダか --sql のどちらかが必要です")
    if root and not root.is_dir():
        raise SystemExit("フォルダがありません: %s" % root)
    out = safe_out(a.out, root)
    rep, plugins = Report("移転前 診断レポート", root or a.sql), None
    if root:
        if (root / "wp-includes/version.php").is_file():
            sums = Checksums(a.checksum_cache, a.offline)
            plugins = scan_wordpress(root, rep, sums, a.review_theme)
            rep.contacted = sums.contacted
        else:
            hits = [p.parent.parent for p in root.glob("*/wp-includes/version.php")] + [p.parent.parent for p in root.glob("*/*/wp-includes/version.php")]
            if hits and not a.static:
                raise SystemExit("WordPressは下の階層にあります。次のどれかを指定してください:\n  " + "\n  ".join(map(str, hits)))
            scan_static(root, rep)
    if a.clamav and root:
        clamav(root, rep)
    elif root:
        rep.gap("ClamAVによる既知マルウェアの検査をしていない(--clamav)")
    if a.sql:
        try:
            scan_db(a.sql, rep, plugins)
        except (OSError, EOFError) as e:
            raise SystemExit("DBダンプを読めません: %s (%s)" % (a.sql, e))
    elif plugins is not None:
        rep.gap("DBダンプの指定がなく、DBは未検査(--sql)")
    if root:
        add_hashes(root, rep)
    return finish(rep, out)


def add_hashes(root, rep):
    """検出したファイルの指紋。中身を送らずに、同じファイルかどうかを確かめられる。"""
    done = {}
    for f in rep.findings:
        rel = re.sub(r":\d+$", "", f["where"])
        if rel not in done:
            p = root / rel
            try:
                done[rel] = digest(p, "sha256") if p.is_file() and not p.is_symlink() else None
            except (OSError, ValueError):
                done[rel] = None
        if done[rel]:
            f["sha256"] = done[rel]


def safe_out(out, *inputs):
    out = Path(out).resolve()
    for i in inputs:
        if i and (out == i or i in out.parents):
            raise SystemExit("出力先が対象フォルダの中です。原本を汚さないよう、外を指定してください: %s" % out)
    return out


def finish(rep, out):
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(rep.as_dict(), ensure_ascii=False, indent=2) + "\n", "utf-8")
    (out / "report.md").write_text(rep.markdown(), "utf-8")
    (out / "share.txt").write_text(rep.share_text(), "utf-8")
    if rep.reinstall:
        (out / "reinstall-plugins.md").write_text(reinstall_markdown(rep.reinstall), "utf-8")
    for t, res in rep.reviews.items():
        (out / ("review-%s.md" % re.sub(r"[^\w.-]", "_", t))).write_text(review_markdown(t, res), "utf-8")
    c = rep.counts()
    print("%s  HIGH %d / MEDIUM %d / INFO %d / 未検査 %d" % (rep.verdict(), c["HIGH"], c["MEDIUM"], c["INFO"], len(rep.gaps)))
    for k, v in rep.areas().items():
        print("  %s: %s" % (k, v))
    print("レポート: %s" % (out / "report.md"))
    return rep.exit_code()


# ---------------------------------------------------------------- access logs

MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
LOG_LINE = re.compile(r'^(.{1,600}?)\s\[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)\]\s+"((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)')
LOG_MAX_LINE = 64 * 1024
LOG_MAX_KEYS = 20000   # 覚えておくURL・接続元の上限。超えたら未検査として書く
LOG_MAX_ROWS = 50      # 1種別あたり報告書に載せる行数
BRUTE = 10             # 24時間以内にこの回数以上失敗したあとの成功を疑う
CORE_ROOT_PHP = {"index.php", "wp-login.php", "wp-cron.php", "xmlrpc.php", "wp-comments-post.php", "wp-signup.php", "wp-activate.php",
                 "wp-trackback.php", "wp-links-opml.php", "wp-mail.php", "wp-blog-header.php", "wp-load.php", "wp-settings.php",
                 "wp-config.php", "wp-config-sample.php"}
# 公式の管理画面(wp-admin直下、7.0で確認)。開けたことがログインの裏付けになるものと、ならないもの
ADMIN_PAGES = {n + ".php" for n in (
    "about admin authorize-application comment contribute credits custom-background custom-header customize edit-comments edit-tags edit "
    "erase-personal-data export-personal-data export font-library freedoms import index link-add link-manager link media-new media-upload media "
    "ms-admin ms-delete-site ms-edit ms-options ms-sites ms-themes ms-upgrade-network ms-users my-sites nav-menus network options-connectors "
    "options-discussion options-general options-media options-permalink options-privacy options-reading options-writing options plugin-editor "
    "plugin-install plugins post-new post press-this privacy-policy-guide privacy profile revision site-editor site-health-info site-health term "
    "theme-editor theme-install themes tools update-core update upload user-edit user-new users widgets").split()}
ADMIN_OTHER = {n + ".php" for n in (
    "admin-ajax admin-post admin-footer admin-functions admin-header async-upload edit-form-advanced edit-form-blocks edit-form-comment "
    "edit-link-form edit-tag-form install-helper install link-parse-opml load-scripts load-styles menu-header menu moderation options-head "
    "setup-config upgrade-functions upgrade widgets-form-blocks widgets-form").split()}
LEAK_NAME = re.compile(  # 普通の配布用zipやsitemap.xml.gzは拾わない
    r"(\.(?:sql|sql\.(?:gz|zip|bz2)|bak|old|orig|swp|log|pem|key|p12|pfx|env|ini)$|^wp-config|~$"
    r"|(?:backup|back-up|dump|public_html|wordpress|htdocs|wp-content|\bwww\b|\bdb\b).*\.(?:zip|tar|tgz|gz|7z|rar)$)", re.I)
PROXY_NETS = [ipaddress.ip_network(n) for n in (  # Cloudflareの公開IP範囲。訪問者のIPではないと分かる
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 "
    "188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 "
    "2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32").split()]
INNER_NETS = [ipaddress.ip_network(n) for n in "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 ::1/128 fc00::/7 fe80::/10".split()]
# 検査で見つかっても、アクセス記録と結び付ける意味がない種別(フォルダ単位・存在しないファイル)
NOT_A_FILE = {"照合できないコード", "配布停止のプラグイン", "古いプラグイン", "本体の欠落", "リンク", "外部スクリプト"}


def to_ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def in_nets(ip, nets):
    return ip is not None and any(ip.version == n.version and ip in n for n in nets)


def parse_log_line(line):
    """1行を (接続元, 時刻, メソッド, パス, クエリ, 状態, 大きさ) にする。読めなければ None。"""
    m = LOG_LINE.match(line)
    if not m:
        return None
    pre, d, mon, y, hh, mm, ss, sign, zh, zm, req, status, size = m.groups()
    try:
        tz = dt.timezone((1 if sign == "+" else -1) * dt.timedelta(hours=int(zh), minutes=int(zm)))
        when = dt.datetime(int(y), MONTHS[mon], int(d), int(hh), int(mm), min(int(ss), 59), tzinfo=tz)
    except (KeyError, ValueError):
        return None
    head = pre.split()
    # 先頭に自サイトのホスト名が付く形式もある。IPがあればそれを、なければ決まった位置の名前を使う
    client = next((t for t in head[:3] if to_ip(t)), None) or (head[1] if len(head) > 3 and head[1] != "-" else head[0] if head else "-")
    parts = req.split(" ")
    if len(parts) < 2 or not re.fullmatch(r"[A-Z]{3,10}", parts[0]):
        return client, when, "", "", "", int(status), 0  # 壊れた要求。行としては読めている
    raw = parts[1]
    if raw.startswith(("http://", "https://")):
        raw = "/" + raw.split("/", 3)[3] if raw.count("/") >= 3 else "/"
    path, _, query = raw.partition("?")
    path = urllib.parse.unquote(path, errors="replace")
    slash = path.endswith("/")
    path = "/" + posixpath.normpath("/" + path).lstrip("/")
    return client, when, parts[0], path + ("/" if slash and path != "/" else ""), query, int(status), 0 if size == "-" else int(size)


def log_files(paths, rep):
    out = []
    for p in map(Path, paths):
        if p.is_dir():
            out += [q for _, q in walk(p.resolve(), rep)]
        elif p.is_file():
            out.append(p)
        else:
            raise SystemExit("ログがありません: %s" % p)
    return out


def log_lines(p):
    with open(p, "rb") as fh:
        packed = fh.read(2) == b"\x1f\x8b"
    with (gzip.open if packed else open)(p, "rb") as fh:
        while True:
            b = fh.readline(LOG_MAX_LINE)
            if not b:
                return
            if len(b) == LOG_MAX_LINE and not b.endswith(b"\n"):  # 長すぎる行は残りを読み飛ばす
                while b and not b.endswith(b"\n"):
                    b = fh.readline(LOG_MAX_LINE)
                yield None
            elif b.strip():
                yield b.decode("utf-8", "replace")


class Hits:
    """同じ場所(または同じ接続元の同じ操作)への記録を1行にまとめる。"""
    def __init__(self):
        self.rows, self.full = {}, False

    def add(self, key, client, when, method=""):
        r = self.rows.get(key)
        if r is None:
            if len(self.rows) >= LOG_MAX_KEYS:
                self.full = True
                return
            r = self.rows[key] = {"n": 0, "post": 0, "first": when, "last": when, "clients": Counter()}
        r["n"] += 1
        r["post"] += method == "POST"
        r["first"], r["last"] = min(r["first"], when), max(r["last"], when)
        if client in r["clients"] or len(r["clients"]) < 1000:
            r["clients"][client] += 1


def stamp(t):
    return t.strftime("%Y-%m-%d %H:%M")


def hit_text(r):
    span = stamp(r["first"]) + ("" if stamp(r["first"]) == stamp(r["last"]) else "〜" + stamp(r["last"]))
    who = ", ".join(clean(k, 60) for k, _ in r["clients"].most_common(3))
    more = len(r["clients"]) - 3
    return "%d回(POST %d) %s 接続元 %s%s" % (r["n"], r["post"], span, who, " ほか%d" % more if more > 0 else "")


def suspects_from(report):
    """scan の report.json から、ファイルを指す検出だけを {相対パス: (重要度, 種別)} で返す。"""
    try:
        d = json.loads(Path(report).read_text("utf-8"))
        found = d["findings"]
        out = {}
        for f in found:
            rel = re.sub(r":\d+$", "", f["where"])
            if f["severity"] == "INFO" or f["category"] in NOT_A_FILE or area_of(f) == "DBと管理者" or "/" not in rel and "." not in rel:
                continue
            if rel not in out or SEV[f["severity"]] < SEV[out[rel][0]]:
                out[rel] = (f["severity"], f["category"])
        return out
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SystemExit("scan の report.json を読めません: %s (%s)" % (report, e))


def admin_action(method, page, query):
    """管理画面での、中身を変えられる操作。クエリの値はここに挙げたものだけを見る。"""
    m = re.search(r"(?:^|&)action=([\w-]{1,40})", query)
    act = m.group(1) if m else ""
    if page == "update.php" and act in ("upload-plugin", "install-plugin", "upload-theme", "install-theme"):
        return "プラグインの追加" if act.endswith("plugin") else "テーマの追加"
    if page == "plugins.php" and act == "activate":
        return "プラグインの有効化"
    if method == "POST" and page in ("plugin-editor.php", "theme-editor.php"):
        return "プログラムの編集"
    if method == "POST" and page == "user-new.php":
        return "ユーザーの追加"
    return ""


def cmd_logs(a):
    out = safe_out(a.out, *[Path(p).resolve() for p in a.paths if Path(p).is_dir()])
    known = []
    for k in a.known_ip:
        try:
            known.append(ipaddress.ip_network(k, strict=False))
        except ValueError:
            raise SystemExit("--known-ip はIPアドレスか範囲で指定してください: %s" % k)
    logins = {"/" + p.strip("/") for p in a.login_path}
    rep = Report("アクセスログ 調査レポート", ", ".join(map(str, a.paths)))
    suspects = suspects_from(a.scan) if a.scan else {}

    # 古い順に読む。順番が違うと「失敗のあとの成功」を取り違える
    order = []
    for p in log_files(a.paths, rep):
        try:
            first = next((r for r in (parse_log_line(x) for _, x in zip(range(200), log_lines(p)) if x) if r), None)
        except (OSError, EOFError, zlib.error) as e:
            rep.gap("読めないログ: %s (%s)" % (p.name, e))
            continue
        if first:
            order.append((first[1], str(p), p))
        else:
            rep.gap("アクセスログの形式として読めない: " + p.name)
    order.sort(key=lambda x: x[:2])

    total = bad = proxied = private = 0
    days, prefixes = Counter(), Counter()
    matched, up_ok, up_err, odd, plug, leaked = Hits(), Hits(), Hits(), Hits(), Hits(), Hits()
    login, admin, actions, rest = Hits(), Hits(), Hits(), Hits()
    fails, broke, probes = {}, {}, Counter()
    lo = hi = None
    ipkind = {}
    for _, _, p in order:
        try:
            for line in log_lines(p):
                total += 1
                r = parse_log_line(line) if line else None
                if r is None:
                    bad += 1
                    continue
                client, when, method, path, query, status, size = r
                lo, hi = min(lo or when, when), max(hi or when, when)
                days[when.date()] += 1
                if client not in ipkind and len(ipkind) < 200000:
                    ip = to_ip(client)
                    ipkind[client] = "proxy" if in_nets(ip, PROXY_NETS) else "private" if in_nets(ip, INNER_NETS) else ""
                kind = ipkind.get(client, "")
                proxied += kind == "proxy"
                private += kind == "private"
                if not method:
                    continue
                ok = 200 <= status < 300
                pre, sep, rest_path = path.partition("/wp-")
                if sep and pre.count("/") <= 3 and ok:
                    prefixes[pre] += 1

                # scan で見つかったファイルが開かれたか。サイトがサブフォルダにある場合も見る
                if suspects and (ok or status in (304, 500)):
                    cut = path.lstrip("/")
                    for depth in range(4):
                        if cut in suspects:
                            if status != 304 or not PHP_EXT.search(cut):
                                matched.add((cut, path[:len(path) - len(cut)].rstrip("/"), status == 500), client, when, method)
                            break
                        _, s, cut = cut.partition("/")
                        if not s:
                            break

                low = path.lower()
                name = low.rstrip("/").rsplit("/", 1)[-1]
                php = re.search(r"^(.*?\.(?:php\d?|phtml|phar|pht|phps))(?:/|$)", path, re.I)
                script = php.group(1) if php else ""
                if "/wp-content/uploads/" in low and php:
                    if ok and not (name == "index.php" and size == 0 and method != "POST"):
                        up_ok.add(script, client, when, method)
                    elif status == 500:
                        up_err.add(script, client, when, method)
                    elif not ok:
                        probes["uploads内のPHPを探す"] += 1
                    continue
                if ok and size and method == "GET" and not low.startswith(("/.well-known/",)) and (
                        re.search(r"/\.(?:env|git/|svn/|htpasswd|aws/|ssh/)", low) or not php and LEAK_NAME.search(name)):
                    leaked.add(path, client, when, method)

                if name == "xmlrpc.php" and method == "POST":
                    probes["xmlrpc.phpへの送信"] += 1
                if method == "POST" and (name == "wp-login.php" or re.search(r"/login_\d{5}/?$", low) or path.rstrip("/") in logins):
                    act = re.search(r"(?:^|&)action=([\w-]+)", query)
                    if act and act.group(1) != "login":
                        continue
                    if status in (301, 307, 308) or status >= 500:  # 転送、またはサイト側の故障。成否とは関係ない
                        continue
                    if status in (302, 303):
                        n, _last = fails.pop(client, (0, None))
                        login.add(client, client, when, method)
                        if n >= BRUTE:
                            broke[client] = [n, when, False]
                    else:
                        probes["ログインの失敗"] += 1
                        n, last = fails.get(client, (0, when))
                        if client not in fails and len(fails) >= LOG_MAX_KEYS:  # 24時間より古い失敗は、もう判定に使わない
                            fails = {k: v for k, v in fails.items() if when - v[1] <= dt.timedelta(hours=24)}
                        if client in fails or len(fails) < LOG_MAX_KEYS:
                            fails[client] = (1 if when - last > dt.timedelta(hours=24) else n + 1, when)
                    continue
                am = re.search(r"/wp-admin/(?:network/|user/)?([\w-]*\.php)?$", low)
                if am and (am.group(1) or "index.php") in ADMIN_OTHER:
                    continue
                if am and (am.group(1) or "index.php") in ADMIN_PAGES:
                    page = am.group(1) or "index.php"
                    if ok:
                        admin.add(client, client, when, method)
                        if client in broke and when - broke[client][1] <= dt.timedelta(hours=1):
                            broke[client][2] = True
                    act = admin_action(method, page, query)
                    if act and status < 400:
                        actions.add((client, act), client, when, method)
                    continue
                if method == "POST" and ok:
                    route = low + "?" + urllib.parse.unquote(query).lower()
                    rm = re.search(r"/wp/v2/(users|plugins)(?:[/&?]|$)", route)
                    if rm and ("/wp-json/" in low or "rest_route=" in route) and status == 201:
                        rest.add("ユーザーの追加(REST API)" if rm.group(1) == "users" else "プラグインの追加(REST API)", client, when, method)
                if php and ok:
                    if re.search(r"/wp-content/(?:plugins|themes|mu-plugins)/", low):
                        if method == "POST":
                            plug.add(script, client, when, method)
                    elif "/wp-includes/" in low or "/wp-content/" in low or "/wp-admin/" in low:
                        if size or method == "POST":
                            odd.add(script, client, when, method)
                    elif script.rsplit("/", 1)[-1].lower() not in CORE_ROOT_PHP:
                        odd.add(script, client, when, method)
        except (OSError, EOFError, zlib.error) as e:
            rep.gap("途中までしか読めないログ: %s (%s)" % (p.name, e))

    good = total - bad
    rep.fact("ログ", "%d個 %d行(読めた行 %d)" % (len(order), total, good))
    if not good:
        rep.gap("読めるアクセスログがなく、侵入の跡は調べられていない")
        rep.notes = LOG_NOTES
        return finish(rep, out)
    rep.fact("期間", "%s 〜 %s(%d日)" % (stamp(lo), stamp(hi), (hi.date() - lo.date()).days + 1))
    rep.gap("%s より前のことは、このログからは分からない" % stamp(lo))
    if bad:
        rep.gap("形式が違って読めない行: %d / %d" % (bad, total))
    empty = [lo.date() + dt.timedelta(days=i) for i in range((hi.date() - lo.date()).days + 1) if lo.date() + dt.timedelta(days=i) not in days]
    if empty:
        rep.gap("記録が1行もない日: %d日(%s%s)。ログが消された、止まっていた、または取り漏れ" % (len(empty), ", ".join(map(str, empty[:5])), " ほか" if len(empty) > 5 else ""))
    masked = (proxied + private) * 2 > good
    if masked:
        rep.gap("接続元の多くが%sのIP。訪問者のIPではないため、接続元ごとの判定(ログインの連打など)は当てにならない" % ("Cloudflare" if proxied >= private else "サーバー内部"))
    if not suspects:
        rep.gap("scan の検出がない、または --scan の指定がなく、見つかったファイルとの突き合わせをしていない")
    if any(h.full for h in (matched, up_ok, up_err, odd, plug, leaked, login, admin, actions, rest)) or len(fails) >= LOG_MAX_KEYS:
        rep.gap("種類が多すぎるため、一部の記録をまとめ切れていない(上限 %d)" % LOG_MAX_KEYS)

    bad_clients = set()

    def emit(rows, sev, category, message, where=lambda k: k):
        rows = sorted(rows, key=lambda kv: (-kv[1]["post"], -kv[1]["n"], str(kv[0])))
        for k, r in rows[:LOG_MAX_ROWS]:
            rep.add(sev, category, where(k), message, hit_text(r))
        if len(rows) > LOG_MAX_ROWS:
            rep.add(sev, category, "ほか%d件" % (len(rows) - LOG_MAX_ROWS), message + "(多いため省略)")

    # 突き合わせ。サブフォルダ設置は、実際に使われている場所だけを認める
    real, opened = {"": 1, **prefixes}, set()
    joined = {}
    for (rel, pre, err), r in matched.rows.items():
        if pre in real:
            joined[(rel, err)] = r
            opened.add(rel)
    for (rel, err), r in sorted(joined.items(), key=lambda kv: (SEV[suspects[kv[0][0]][0]], kv[0])):
        sev, cat = suspects[rel]
        entry = rel in CORE_ROOT_PHP or rel.startswith("wp-admin/")
        if cat == "放置ファイル":
            sev, msg = ("INFO", "放置ファイルを開こうとしてエラーになった") if err else ("HIGH", "公開領域に置かれたファイルが、外から取られた可能性")
        elif not PHP_EXT.search(rel):
            sev, msg = "MEDIUM" if sev == "MEDIUM" else "HIGH", "検査で見つかったファイルが、閲覧者に配信されていた"
        elif entry:
            sev, msg = "MEDIUM", "検査で見つかったファイル。普段から開かれる場所なので、アクセスだけでは判断できない"
        else:
            msg = "検査で見つかったファイルが、外から直接%s" % ("開かれ、エラーになった(動いた可能性は残る)" if err else "開かれていた")
            if not err:
                bad_clients.update(r["clients"])
        rep.add(sev, "使われた形跡", rel, "%s(検査での種別: %s)" % (msg, cat), hit_text(r))
    if suspects:
        rep.fact("検査との突き合わせ", "検出したファイル %d個のうち、期間内に開かれた記録があるもの %d個" % (len(suspects), len(opened)))

    seen = lambda k: any(k.endswith("/" + rel) for rel in opened)
    for r in up_ok.rows.values():
        bad_clients.update(r["clients"])
    emit([x for x in up_ok.rows.items() if not seen(x[0])], "HIGH", "uploads内のPHP", "画像置き場のPHPが、エラーにならずに開かれていた")
    emit([x for x in up_err.rows.items() if not seen(x[0])], "MEDIUM", "uploads内のPHP", "画像置き場のPHPを開いてエラーになった。ファイルがあり、動いた可能性")
    emit([x for x in leaked.rows.items() if not seen(x[0])], "MEDIUM", "取られた可能性", "公開してはいけない種類の名前のファイルに、中身を返していた")
    emit([x for x in odd.rows.items() if not seen(x[0])], "MEDIUM", "標準にないPHP", "WordPressで普段は直接開かれないPHPが、エラーにならずに開かれていた(用途の確認が必要)")
    emit([x for x in plug.rows.items() if not seen(x[0])], "INFO", "プラグイン内のPHP", "プラグインやテーマのPHPに直接データが送られた(正規の機能のこともある)")

    is_known = lambda c: in_nets(to_ip(c), known)
    for c, (n, when, used) in sorted(broke.items(), key=lambda kv: kv[1][1]):
        rep.add("HIGH" if used and not is_known(c) else "MEDIUM", "ログインの突破", c,
                "%d回続けて失敗したあと、成功したと思われる記録%s" % (n, "と、その後の管理画面の表示" if used else ""), stamp(when))
        if used:
            bad_clients.add(c)
    for (c, act), r in sorted(actions.rows.items(), key=lambda kv: kv[1]["first"]):
        if c in admin.rows:  # ログインしていない人の要求も同じ応答になるため、管理画面を開けた接続元だけを見る
            sev = "HIGH" if c in bad_clients and not masked else "INFO" if is_known(c) else "MEDIUM"
            rep.add(sev, "管理画面での操作", c, act + ("。この接続元には、ほかの検出もある" if sev == "HIGH" else "。心当たりの確認が必要" if sev == "MEDIUM" else ""), hit_text(r))
    for act, r in rest.rows.items():
        rep.add("MEDIUM", "管理画面での操作", "REST API", act + "。心当たりの確認が必要", hit_text(r))
    users = []
    for c in set(login.rows) | set(admin.rows):
        l, v = login.rows.get(c), admin.rows.get(c)
        first, last = min(x["first"] for x in (l, v) if x), max(x["last"] for x in (l, v) if x)
        users.append((first, c, "ログイン%d回 画面%d回 %s〜%s" % (l["n"] if l else 0, v["n"] if v else 0, stamp(first), stamp(last)), bool(v)))
    users.sort(key=lambda u: (u[0], u[1]))
    for first, c, text, viewed in users[:LOG_MAX_ROWS]:
        if is_known(c):
            continue
        hot = c in bad_clients and viewed and not masked
        rep.add("HIGH" if hot else "MEDIUM" if known and viewed else "INFO", "管理画面の利用", c,
                "怪しいファイルを開いた接続元が、管理画面も使っていた" if hot else "管理画面を使った、またはログインに成功したと思われる接続元。本人の確認が必要", text)
    if len(users) > LOG_MAX_ROWS:
        rep.gap("管理画面を使った接続元が多く、先頭の%d件だけを載せた(全%d件)" % (LOG_MAX_ROWS, len(users)))
    if admin.rows and not login.rows and not probes["ログインの失敗"]:
        rep.gap("ログインの記録がない。ログイン画面のURLを変えている場合は --login-path で指定する")
    for k, n in sorted(probes.items()):
        rep.add("INFO", "外からの探り", k, "%d回。どのサイトにも来るもので、これだけでは侵入を意味しない" % n)
    rep.notes = LOG_NOTES
    return finish(rep, out)


LOG_NOTES = [
    "跡がないことは、侵入がなかった証明にはならない。ログは後から消せるうえ、保存期間も短い",
    "送信の中身はログに残らない。ログインの成功は、応答の番号からの推定",
    "情報が漏れたか、どこから入られたかは断定しない。必要なら専門の調査会社に頼む",
]


def cmd_summary(a):
    """拾えたか・汚染・侵入の跡を1枚にまとめる。"""
    case = Path(a.case).resolve() if a.case else None
    if case and not case.is_dir():
        raise SystemExit("フォルダがありません: %s" % case)

    def load(given, sub):
        p = Path(given) if given else case / sub / "report.json" if case else None
        if p is None or not given and not p.is_file():
            return None
        try:
            d = json.loads(p.read_text("utf-8"))
            d["counts"]["HIGH"], d["facts"], d["not_checked"], d["findings"], d["areas"]
            return d
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise SystemExit("報告書を読めません: %s (%s)" % (p, e))
    scan, logs = load(a.scan, "report"), load(a.logs, "report-logs")
    if not scan and not logs:
        raise SystemExit("scan か logs の report.json が必要です(--scan / --logs / --case)")

    def state(findings, gaps, checked=True):
        if not checked:
            return "調べられなかった"
        sev = {f["severity"] for f in findings}
        head = "疑いのある跡が見つかった" if "HIGH" in sev else "人による確認が必要" if "MEDIUM" in sev else "見つからなかった"
        return head + ("(調べられなかった項目あり)" if gaps else "")
    rows = []
    got = (case / "fetch-result.txt").read_text("utf-8").strip() if case and (case / "fetch-result.txt").is_file() else ""
    rows.append(("1. データを拾えたか", "ファイル", {"match": "拾えた(移転元と全件一致)", "mismatch": "拾えたが、移転元と食い違いがある"}.get(
        got, "拾えた(取り漏れの確認はしていない)" if scan and "ファイル" in scan["facts"] else "調べられなかった")))
    rows.append(("", "DB", "拾えた" if scan and "DB" in scan["facts"] else "拾えていない"))
    rows.append(("", "アクセスログ", "拾えた(%s)" % clean(logs["facts"]["期間"], 80) if logs and "期間" in logs["facts"] else "拾えていない"))
    sf = scan["findings"] if scan else []
    dbf = [f for f in sf if area_of(f) == "DBと管理者"]
    db_ok = bool(scan) and scan["areas"].get("DBと管理者", "検査していない") != "検査していない"
    filef = [f for f in sf if area_of(f) != "DBと管理者"]
    rows.append(("2. 汚染されていないか", "ファイル", state(filef, scan and scan["not_checked"], bool(scan) and "ファイル" in scan["facts"])))
    rows.append(("3. 不正アクセスの跡", "DB(管理者、自動処理、埋め込み)", state(dbf, False, db_ok)))
    rows.append(("", "アクセスログ", state(logs["findings"] if logs else [], logs and logs["not_checked"], bool(logs) and "期間" in logs["facts"])))
    esc = lambda s: re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", clean(s, 300))
    md = ["# 移す前の確認 まとめ", "", "**見つからなかったことは、安全であることの保証ではありません。**", "", "| 確認すること | 対象 | 結果 |", "|---|---|---|"]
    md += ["| %s | %s | %s |" % r for r in rows]
    for title, d in (("検査", scan), ("アクセスログ", logs)):
        if d:
            top = [f for f in d["findings"] if f["severity"] == "HIGH"]
            md += ["", "## %s: 先に見るもの(HIGH %d件)" % (title, len(top)), ""]
            md += ["- %s: %s — %s" % (esc(f["category"]), esc(f["where"]), esc(f["message"])) for f in top[:15]] or ["- なし"]
            if len(top) > 15:
                md.append("- ほか%d件は報告書を参照" % (len(top) - 15))
    gaps = [(t, g) for t, d in (("検査", scan), ("アクセスログ", logs)) if d for g in d["not_checked"]]
    md += ["", "## 調べられなかったこと(%d件)" % len(gaps), ""] + (["- %s: %s" % (t, esc(g)) for t, g in gaps[:40]] or ["- なし"])
    if len(gaps) > 40:
        md.append("- ほか%d件は報告書を参照" % (len(gaps) - 40))
    out = safe_out(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.md").write_text("\n".join(md) + "\n", "utf-8")
    for r in rows:
        print("%s / %s: %s" % (r[0] or "  〃", r[1], r[2]))
    print("まとめ: %s" % (out / "summary.md"))
    return 1 if any("疑い" in r[2] or "確認が必要" in r[2] or "食い違い" in r[2] for r in rows) else 2


# ---------------------------------------------------------------- share

OWN, FOLDER = "<自サイト>", "<フォルダ>"
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/\d{1,3})?(?![\w:])", re.I)
EMAIL = re.compile(r"[\w.+*%-]+@[\w-]+(?:\.[\w-]+)*")
PHONE = re.compile(r"(?<![\w-])(?:\+81[- ]?|0)\d{1,4}[- ]\d{1,4}[- ]\d{3,4}(?![\w-])")
SECRET = re.compile(r"""((?:pass(?:word|wd)?|pwd|secret|token|api_?key|auth|salt|_KEY)\w*['"]?\s*(?:=>|[=:,])\s*)(['"]?)[^'"\s,;)&]{3,}\2?""", re.I)
PASSHASH = re.compile(r"\$(?:wp\$2y|P|H|2[aby]|argon2\w*)\$[\w./$=,+-]{8,}")
QUERY = re.compile(r"([?&;](?:e?mail|name|user\w*|login|log|tel|phone|address|key|q|s)=)[^&\s#]+", re.I)
HOME = re.compile(r"(?<![\w.])/(?:home\d*|var/www|Users|usr/home|virtual|srv|web)(?:/[^/\s'\"]+){1,2}")
WIDE = re.compile(r"[^\x00-\x7f]+(?:[ ]?[^\x00-\x7f]+)*")
FIXED_WHERE = re.compile(r"^(全体|ほか\d+件)$")
SEND_FACTS = ("WordPress", "種類", "ファイル", "DB", "ClamAV", "プラグイン", "ログ", "期間", "検査との突き合わせ")


class Mask:
    """名前や連絡先を伏せる。同じものは同じ番号になるので、つながりは分かる。"""

    def __init__(self, reports, hosts=(), words=()):
        self.seen, self.used = {}, Counter()
        hosts = {h.strip().lower() for h in hosts if h.strip()}
        users, themes = set(), set()
        for d in reports:
            for k in ("siteurl", "home"):
                h = urllib.parse.urlsplit(str(d["facts"].get(k, ""))).hostname
                if h:
                    hosts.add(h.lower())
            for f in d["findings"]:
                if f["category"] == "管理者" and not f["where"].startswith("ID="):
                    users.add(f["where"])
                m = re.match(r"wp-content/themes/([^/]+)$", f["where"])
                if m and f["category"] == "照合できないコード":
                    themes.add(m.group(1))
        self.cut = sorted(hosts | {x.lower() for x in themes | users | set(words)}, key=len, reverse=True)
        bases = {h[4:] if h.startswith("www.") else h for h in hosts}
        longest = lambda xs: "|".join(re.escape(x) for x in sorted(xs, key=len, reverse=True))
        self.hosts = re.compile(r"(?<![\w-])(?:[\w-]+\.)*(?:%s)(?![\w-]|\.\w)" % longest(bases), re.I) if bases else None
        self.words = [(re.compile(re.escape(w), re.I), "伏せた語") for w in sorted({w for w in words if w}, key=len, reverse=True)]
        labels = {b.split(".")[0] for b in bases if "." in b}
        self.labels = [re.compile(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(x), re.I) for x in labels if len(x) > 3 and x not in ("blog", "shop", "test", "site", "mail", "home", "news", "info")]
        # 短い名前は、ほかの語の一部に当たりやすいので、前後が英数字でないときだけ置き換える
        self.words += [(re.compile(r"(?<![\w-])%s(?![\w-])" % re.escape(x)), n) for xs, n in ((themes, "テーマ"), (users, "ユーザー")) for x in sorted(xs, key=len, reverse=True)]
        self.guess = not bases

    def token(self, kind, value):
        k = (kind, value.lower())
        if k not in self.seen:
            self.used[kind] += 1
            self.seen[k] = "<%s%d>" % (kind, self.used[kind])
        return self.seen[k]

    def text(self, s, own_words=False):
        """own_words=True は、日本語がツールの決まり文句だけの欄。それ以外の日本語は字数だけ残す。"""
        s = re.sub(r"review-\S+\.md", "review-<テーマ>.md", clean(s, 400))
        for w in self.cut:  # 抜き書きの終わりで名前が切れていても伏せる
            n = next((n for n in range(len(w) - 1, 3, -1) if s.lower().rstrip("…").endswith(w[:n])), 0)
            if n:
                s = s.rstrip("…")[:-n] + "<途中で切れた名前>"
                break
        s = EMAIL.sub("<メール>", s)
        if self.hosts:
            s = self.hosts.sub(OWN, s)
        for rx, kind in self.words:
            s = rx.sub(lambda m: self.token(kind, m.group()), s)
        for rx in self.labels:
            s = rx.sub(OWN, s)
        s = PASSHASH.sub("<パスワードの記録>", s)
        s = SECRET.sub(lambda m: m.group(1) + "<値>", s)
        s = QUERY.sub(r"\1<値>", s)
        s = HOME.sub(FOLDER, s)
        s = PHONE.sub("<電話>", s)
        s = IPV4.sub(lambda m: self.token("IP", m.group()), s)
        s = IPV6.sub(lambda m: self.token("IP", m.group()) if re.search(r"[0-9a-f]", m.group(), re.I) and not re.fullmatch(r"\d{1,2}:\d\d:\d\d", m.group()) else m.group(), s)
        if not own_words:
            parts = re.split(r"(<[^<>\s]{1,12}>)", s)
            s = "".join(p if i % 2 else WIDE.sub(lambda m: "<日本語%d字>" % len(m.group()), p) for i, p in enumerate(parts))
        return s


LOG_KINDS = ("使われた形跡", "ログインの突破", "管理画面での操作", "管理画面の利用", "外からの探り")


def load_report(p):
    try:
        d = json.loads(Path(p).read_text("utf-8"))
        if d["tool"] != "cleanmig" or not isinstance(d["facts"], dict) or not isinstance(d["not_checked"], list):
            raise ValueError("cleanmigの報告書ではない")
        for f in d["findings"]:
            if not all(isinstance(f[k], str) for k in ("severity", "category", "where", "message", "evidence")) or f["severity"] not in SEV:
                raise ValueError("検出の形が違う")
        return d
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SystemExit("報告書を読めません: %s (%s)" % (p, e))


def make_share(paths, out, hosts=(), words=(), evidence=True):
    reports = [load_report(p) for p in paths]
    mask = Mask(reports, hosts, words)
    rows, local, no = [], [], 0
    parts = []
    for d in reports:
        gaps = [mask.text(re.sub(r"(照合できない\([^)]*\)|ファイル|フォルダ|未検査|ログ|検査|まで): .*$", lambda m: m.group(0) if m.group(1).startswith("照合") else m.group(1) + ": <場所>", g), True) for g in d["not_checked"]]
        parts.append({"title": clean(d["title"], 80), "created_at": clean(str(d.get("created_at", "")), 40), "version": clean(str(d.get("version", "")), 20),
                      "facts": {k: mask.text(str(v), True) for k, v in d["facts"].items() if k in SEND_FACTS}, "not_checked": gaps})
        for f in sorted(d["findings"], key=lambda f: SEV[f["severity"]]):
            no += 1
            c, ev = f["category"], f["evidence"]
            if c == "管理者":
                where = f["where"] if f["where"].startswith("ID=") else mask.token("ユーザー", f["where"])
                ev = " ".join(re.findall(r"登録 [\d-]{10}", ev))
            else:
                where = f["where"] if FIXED_WHERE.match(f["where"]) else mask.text(f["where"])
            keep = c == "スパムによくある言葉" or c in LOG_KINDS or c == "管理者" or c in ("暗号化の疑い", "照合できないコード")
            row = {"no": no, "severity": f["severity"], "category": clean(c, 60), "where": where, "message": mask.text(f["message"], True),
                   "evidence": mask.text(ev, keep) if evidence else ""}
            if re.fullmatch(r"[0-9a-f]{64}", str(f.get("sha256", ""))):
                row["sha256"] = f["sha256"]
            rows.append(row)
            local.append((no, f["severity"], c, f["where"]))
    data = {"format": "cleanmig-share", "format_version": 1, "tool_version": VERSION, "reports": parts, "findings": rows}
    out.mkdir(parents=True, exist_ok=True)
    (out / "send.json").write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", "utf-8")
    esc = lambda s: re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", str(s))
    md = ["# 送る内容の確認", "", "`send.json` に入っているものは、これで全部です。**送る前に最後まで目を通してください。**", "",
          "伏せたもの: このサイトの名前、メールアドレス、電話番号、IPアドレス、管理者名、独自テーマの名前、パスワードや鍵、日本語の本文。",
          "残したもの: ファイルの場所、プラグインの名前、怪しい部分の抜き書き(1件あたり最大160字ほど)、ほかのサイトの名前、ファイルの指紋(SHA-256)。", "",
          "**自動の置き換えなので、漏れることがあります。** 残っていたら `--hide 言葉` を付けて作り直します。抜き書きを全部外すには `--no-evidence` を付けます(判断できない件数は増えます)。", ""]
    if mask.guess:
        md += ["> **このサイトの名前が分からないため、伏せていません。** `--own-host example.com` を付けて作り直してください。", ""]
    for p in parts:
        md += ["## " + esc(p["title"]), ""] + ["- %s: %s" % (esc(k), esc(v)) for k, v in p["facts"].items()] + ["- 調べられなかったこと: " + esc(g) for g in p["not_checked"]] + [""]
    md += ["## 検出(%d件)" % len(rows), "", "| 番号 | 重要度 | 種別 | 場所 | 内容 | 抜き書き |", "|---|---|---|---|---|---|"]
    md += ["| %d | %s | %s | %s | %s | %s |" % tuple(esc(r[k]) if k != "no" else r[k] for k in ("no", "severity", "category", "where", "message", "evidence")) for r in rows]
    (out / "send-preview.md").write_text("\n".join(md) + "\n", "utf-8")
    keep = ["# 番号と元の場所の対応表", "", "**これは送らないでください。** 判定が番号で返ってきたときに、どのファイルかを調べるためのものです。", "",
            "| 番号 | 重要度 | 種別 | 元の場所 |", "|---|---|---|---|"] + ["| %d | %s | %s | %s |" % (n, s, esc(c), esc(w)) for n, s, c, w in local]
    (out / "keep-local.md").write_text("\n".join(keep) + "\n", "utf-8")
    print("検出 %d件を、名前や連絡先を伏せてまとめました(まだどこにも送っていません)" % len(rows))
    print("  送るもの      : %s" % (out / "send.json"))
    print("  先に目を通す  : %s" % (out / "send-preview.md"))
    print("  送らずに保管  : %s" % (out / "keep-local.md"))
    if mask.guess:
        print("注意: サイトの名前が分からず、伏せていません。--own-host example.com を付けて作り直してください")
    return 0


def cmd_share(a):
    return make_share(a.report, safe_out(a.out), a.own_host, a.hide, not a.no_evidence)


def cmd_check(a):
    """検査から、送るファイル作りまで。途中の終了コードにかかわらず、できるところまで進める。"""
    out = safe_out(a.out, Path(a.root).resolve())
    print("[1/4] ファイルとDBを調べる")
    codes = [main(["scan", a.root, "--out", str(out / "scan")] + (["--sql", a.sql] if a.sql else []) + (["--offline"] if a.offline else []))]
    reports = [out / "scan/report.json"]
    if a.logs:
        print("[2/4] アクセスログを調べる")
        codes.append(main(["logs", *a.logs, "--scan", str(reports[0]), "--out", str(out / "logs")]))
        reports.append(out / "logs/report.json")
    else:
        print("[2/4] アクセスログ: 指定がないので飛ばす(--logs)")
    print("[3/4] まとめる")
    main(["summary", "--scan", str(reports[0]), "--out", str(out)] + (["--logs", str(reports[1])] if a.logs else []))
    print("[4/4] 見てもらうためのファイルを作る")
    make_share(reports, out / "share", a.own_host, a.hide)
    return 1 if 1 in codes else 2 if 2 in codes or not a.logs else 0


# ---------------------------------------------------------------- DNS

DOH = "https://cloudflare-dns.com/dns-query"
RR = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "DS": 43, "CAA": 257}
RR_NAME = {v: k for k, v in RR.items()}
SUBS = ("www mail smtp pop pop3 imap ftp webmail autodiscover autoconfig m sp blog shop store api app dev stg staging test demo admin cms "
        "cdn img static files docs support help news recruit lp mta-sts ns1 ns2 vpn remote").split()
MAIL_SUBS = {"mail", "smtp", "pop", "pop3", "imap", "webmail", "autodiscover", "autoconfig"}
TXT_SUBS = ("_dmarc", "_mta-sts", "_smtp._tls", "default._bimi", "_domainkey")
SRV_SUBS = ("_autodiscover._tcp", "_submission._tcp", "_submissions._tcp", "_imaps._tcp", "_sip._tls", "_sipfederationtls._tcp")
DKIM = "default cf2024-1 google selector1 selector2 s1 s2 k1 k2 k3 mail dkim key1 key2 smtp".split()


def rr_value(kind, data):
    """比べられる形にそろえる。"""
    data = data.strip()
    if kind == "TXT":
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
        return re.sub(r"\\(.)", r"\1", "".join(parts)) if parts else data
    if kind in ("MX", "SRV"):
        f = data.lower().split()
        return " ".join(f[:-1] + [f[-1].rstrip(".") or "."]) if f else data
    if kind == "CAA":
        return data.replace('"', "").lower()
    return data.lower().rstrip(".")


def doh(name, kind):
    """1つの名前を引き、[(種類, 値, TTL)] を返す。CNAMEの先の値は含めない。"""
    url = DOH + "?" + urllib.parse.urlencode({"name": name, "type": kind})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=15) as r:
        d = json.loads(r.read(1 << 20))
    if d.get("Status") not in (0, 3):
        raise OSError("DNSの応答コード %s" % d.get("Status"))
    return [(RR_NAME[a["type"]], rr_value(RR_NAME[a["type"]], a["data"]), a.get("TTL", 0)) for a in d.get("Answer", [])
            if a.get("type") in RR_NAME and a["name"].rstrip(".").lower() == name.lower() and RR_NAME[a["type"]] in (kind, "CNAME")]


def parse_zone(text, domain):
    """Cloudflareの画面で書き出したBIND形式のファイルを読む。{(名前, 種類): {値: プロキシか}}"""
    out, origin, last = {}, domain, domain
    for raw in text.splitlines():
        quoted, line, tags = False, "", ""
        for i, ch in enumerate(raw):
            if ch == '"' and raw[i - 1:i] != "\\":
                quoted = not quoted
            if ch == ";" and not quoted:
                tags = raw[i:]
                break
            line += ch
        if not line.strip():
            continue
        if line.startswith("$"):
            f = line.split()
            if f[0].upper() == "$ORIGIN" and len(f) > 1:
                origin = f[1].rstrip(".").lower()
            continue
        f = line.split(None, 1) if not line[0].isspace() else [None, line.strip()]
        if len(f) < 2:
            continue
        name = last if f[0] is None else origin if f[0] == "@" else f[0].rstrip(".").lower() if f[0].endswith(".") else (f[0] + "." + origin).lower()
        last = name
        m = re.match(r"(?:(?:\d+[smhdw]?|IN)\s+)*([A-Z]+)\s+(.*)$", f[1], re.I)
        if m and m.group(1).upper() in RR:
            kind = m.group(1).upper()
            out.setdefault((name, kind), {})[rr_value(kind, m.group(2))] = "cf-proxied:true" in tags
    return out


def ct_names(domain):
    """証明書の公開記録(crt.sh)から、過去に証明書が出た名前を集める。"""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    for last in (False, True):  # 混んでいてエラーになることが多いので、1回だけやり直す
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=45) as r:
                rows = json.loads(r.read(40 << 20))
            break
        except (OSError, ValueError):
            if last:
                raise
            time.sleep(5)
    found = set()
    for row in rows:
        for n in str(row.get("name_value", "")).lower().split("\n"):
            n = n.strip().rstrip(".").removeprefix("*.")
            if n.endswith("." + domain) and re.fullmatch(r"[a-z0-9_.-]{1,253}", n):
                found.add(n)
    return sorted(found, key=lambda n: (n.count("."), n))


def cmd_dns(a):
    try:
        domain = a.domain.strip().rstrip(".").lower().encode("idna").decode()
    except UnicodeError:
        domain = ""
    if not HOSTNAME.match(domain):
        raise SystemExit("ドメインは example.com の形で指定してください: %s" % a.domain)
    out = safe_out(a.out)
    zone = None
    if a.zone_file:
        try:
            zone = parse_zone(Path(a.zone_file).read_text("utf-8-sig"), domain)
        except (OSError, UnicodeDecodeError) as e:
            raise SystemExit("ゾーンファイルを読めません: %s (%s)" % (a.zone_file, e))
        if not any(n == domain or n.endswith("." + domain) for n, _ in zone):
            raise SystemExit("%s のレコードが見つかりません。Cloudflareの「インポートとエクスポート」で書き出したファイルか確かめてください" % domain)
    rep = Report("DNS切り替え前 確認レポート", domain)
    now, ttls, asked, failed = {}, {}, 0, []

    def ask(name, kind):
        nonlocal asked
        asked += 1
        try:
            got = doh(name, kind)
        except (OSError, ValueError, KeyError) as e:
            failed.append("%s %s" % (name, kind))
            if len(failed) >= 5 and not now:
                raise SystemExit("DNSを引けません。インターネットへの接続を確かめてください(%s)" % e)
            return []
        for k, v, ttl in got:
            now.setdefault((name, k), {})[v] = False
            ttls[(name, k)] = ttl
        return [v for k, v, _ in got if k == kind]

    ns = ask(domain, "NS")
    if not ns:
        raise SystemExit("%s のネームサーバーが見つかりません。www などを付けず、ドメイン本体を指定してください" % domain)
    for k in ("A", "AAAA", "MX", "TXT", "CAA", "DS"):
        ask(domain, k)
    junk = "cleanmig-%s.%s" % (hashlib.sha1(domain.encode()).hexdigest()[:10], domain)
    wild = {}
    for k in ("A", "AAAA", "TXT"):
        ask(junk, k)
    for key in [k for k in now if k[0] == junk]:
        wild[key[1]] = now.pop(key)
        ttls.pop(key, None)
    names = [(s + "." + domain, k) for s in SUBS for k in ("A", "AAAA")]
    names += [(s + "." + domain, "TXT") for s in TXT_SUBS] + [(s + "." + domain, "SRV") for s in SRV_SUBS]
    sel = [s for s in dict.fromkeys(DKIM + a.selector) if re.fullmatch(r"[A-Za-z0-9._-]{1,60}", s)]
    names += [(s + "._domainkey." + domain, "TXT") for s in sel]
    names += [(n.strip(".").lower() + "." + domain, k) for n in a.name if re.fullmatch(r"[\w.-]{1,120}", n) for k in ("A", "AAAA", "TXT")]
    if a.ct:
        try:
            old = ct_names(domain)
            rep.contacted.append("https://crt.sh/ (%s の証明書の公開記録)" % domain)
            rep.fact("証明書の記録にあった名前", "%d件" % len(old))
            if len(old) > 300:
                rep.gap("証明書の記録にある名前が多いため、先頭の300件だけを調べた(全%d件)" % len(old))
            names += [(n, k) for n in old[:300] for k in ("A", "AAAA")]
        except (OSError, ValueError, AttributeError) as e:
            rep.gap("証明書の公開記録を読めなかった(混んでいることが多い。時間をおいて試す): %s" % e)
    else:
        rep.gap("証明書の公開記録からは名前を探していない(--ct)")
    if zone:
        names += [(n, "A" if k == "CNAME" else k) for n, k in zone if (n == domain or n.endswith("." + domain)) and k not in ("NS", "DS") and "*" not in n]
    mx = [v.split()[-1] for v in now.get((domain, "MX"), {})]
    names += [(h, k) for h in mx if h.endswith("." + domain) for k in ("A", "AAAA")]
    for n, k in dict.fromkeys(names):
        if (n, k) not in now:
            ask(n, k)
    # 見つかった名前の下に www があるか(www.shop.example.com など、二重のサブドメイン)
    for n in sorted({n for n, k in now if k in ("A", "AAAA", "CNAME") and n.endswith("." + domain) and not n.startswith("www.")}):
        if ("www." + n, "A") not in now:
            ask("www." + n, "A")
    for key in list(now):  # 何でも受けるレコードの分は、個別のレコードとして数えない
        if key[0] != domain and key[1] in wild and now[key] == wild[key[1]]:
            now.pop(key)
    rep.contacted.insert(0, "%s (%s に関する名前を %d回 問い合わせ)" % (DOH, domain, asked))
    ips = lambda n: set(now.get((n, "A"), {})) | set(now.get((n, "AAAA"), {}))
    on_cf = all(x.endswith(".ns.cloudflare.com") for x in ns)
    rep.fact("ネームサーバー", ", ".join(ns))
    rep.fact("見つかったレコード", "%d件" % sum(len(v) for (n, k), v in now.items()))
    rep.fact("メールの届け先(MX)", ", ".join(sorted(now.get((domain, "MX"), {}))) or "なし")

    if (domain, "DS") in now:
        rep.add("INFO" if on_cf else "HIGH", "DNSSEC", domain, "有効になっている" if on_cf else
                "有効なままネームサーバーを変えると、サイトもメールもつながらなくなる。先に今の管理会社で無効にする", "")
    if on_cf:
        rep.add("INFO", "ネームサーバー", domain, "すでにCloudflareを使っている")
    mail_hosts = {h for h in mx if h == domain or h.endswith("." + domain)}
    if domain in mx:
        rep.add("HIGH", "メールの届け先", domain, "MXがドメイン自身を指している。Webの向き先を変えると、メールも止まる。先に mail などの名前を作り、MXをそこへ向ける",
                "今のIP " + ", ".join(sorted(ips(domain))))
    for h in sorted(mail_hosts - {domain}):
        if (h, "CNAME") in now:
            to = next(iter(now[(h, "CNAME")]))
            rep.add("HIGH" if to == domain else "MEDIUM", "メールの届け先", h, "MXの先が別名(CNAME)になっている" + ("。Webの向き先と一緒に変わり、メールが止まる" if to == domain else ""), to)
        elif ips(h) & ips(domain):
            rep.add("INFO", "メールの届け先", h, "Webと同じサーバー。Webを移しても、このレコードは今のIPのまま残す。旧サーバーを解約するとメールも止まる", ", ".join(sorted(ips(h))))
    for v in now.get((domain, "TXT"), {}):
        if v.lower().startswith("v=spf1") and re.search(r"(?:^|\s)[+?~]?(?:a|mx)(?=\s|$|/)", v, re.I):
            rep.add("MEDIUM", "SPF", domain, "送信元を「a」や「mx」で許可している。Webの向き先を変えると中身が変わり、メールが迷惑メール扱いになることがある", v)
    if mx and not any(v.lower().startswith("v=spf1") for v in now.get((domain, "TXT"), {})):
        rep.add("INFO", "SPF", domain, "見つからない(もともと設定していないこともある)")
    if mx and not any("._domainkey." in n for n, _ in now):
        rep.gap("DKIMのレコードが見つからない。名前はメール会社ごとに違うため、設定しているなら --selector で指定する")
    if wild:
        rep.add("MEDIUM", "何でも受けるレコード", "*." + domain, "登録のない名前にも応答する設定。必要かどうかを決める", "; ".join("%s %s" % (k, ", ".join(v)) for k, v in wild.items()))
    proxied = {n for (n, k), vals in (zone or {}).items() if any(vals.values())}
    webs = {n for n, k in list(now) + list(zone or {}) if k in ("A", "AAAA", "CNAME") and n.endswith("." + domain) and "_" not in n and n not in mail_hosts}
    for n in sorted(n for n in webs if n[:-len(domain) - 1].count(".") >= 1):
        rep.add("HIGH" if n in proxied else "MEDIUM", "二重のサブドメイン", n,
                ("プロキシ(オレンジの雲)になっている。" if n in proxied else "") + "Cloudflareの無料の証明書は1段目までなので、プロキシやAccess、Tunnelを通すとhttpsで開けない。まだ使う名前かを確かめ、不要なら写さない。使うなら1段の名前に変えるか、「DNSのみ」のままにする")
    if (domain, "CAA") in now:
        caa = list(now[(domain, "CAA")])
        ok = [x for x in CF_CAS if any(re.search(r"\bissue\s+" + re.escape(x), v) for v in caa)]
        limited = any(re.search(r"\bissue\s", v) for v in caa)
        rep.add("MEDIUM" if limited and not ok else "INFO", "CAA", domain, "証明書の発行元を制限している。" + (
            "Cloudflareが使う発行元(%s)がなく、新しい証明書を作れないことがある。切り替える前に足す" % ", ".join(CF_CAS) if limited and not ok else "引っ越し先の発行元が含まれるか確かめる"), ", ".join(caa))
    slow = sorted("%s %s=%d秒" % (n, k, t) for (n, k), t in ttls.items() if (n, k) in now and k in ("A", "AAAA", "CNAME", "MX") and t > 3600)
    if slow:
        rep.add("INFO", "TTL", domain, "長いTTL。切り替えの前日までに300秒へ下げると、戻すときに早い", ", ".join(slow[:5]))

    if zone is None:
        rep.gap("新しいDNSとの突き合わせをしていない(--zone-file)")
    elif not on_cf:
        kinds = lambda n, k: k in ("MX", "SRV") or k == "TXT" and (n == domain or "_domainkey" in n or n.startswith("_")) or n in mail_hosts or n.split(".")[0] in MAIL_SUBS
        same = 0
        for (n, k), vals in sorted(now.items()):
            if k in ("NS", "DS") and n == domain:
                continue
            new = zone.get((n, k), {})
            for v in vals:
                if v in new:
                    same += 1
                    continue
                rep.add("HIGH" if kinds(n, k) else "MEDIUM", "写し漏れ", "%s %s" % (n, k),
                        "今あるレコードが、新しいDNSにない" + ("、または値が違う" if new else ""), "今: %s%s" % (v, " / 新: " + ", ".join(new) if new else ""))
        for (n, k), vals in sorted(zone.items()):
            if any(vals.values()) and (n in mail_hosts or n != domain and n.split(".")[0] in MAIL_SUBS | {"ftp"}):
                rep.add("HIGH" if n in mail_hosts else "MEDIUM", "プロキシ", n, "メールやFTPの名前がプロキシ(オレンジの雲)になっている。「DNSのみ」に変える")
            elif any(vals.values()) and n in (domain, "www." + domain):
                rep.add("INFO", "プロキシ", n, "Webがプロキシを通る。ネームサーバーを変えるだけの段階では「DNSのみ」にしておくと、原因を切り分けやすい")
        extra = sorted("%s %s" % (n, k) for (n, k), vals in zone.items() if k != "NS" and (n, k) not in now and "*" not in n)
        if extra:
            rep.add("INFO", "新しいDNSだけにある", ", ".join(extra[:10]) + (" ほか%d件" % (len(extra) - 10) if len(extra) > 10 else ""), "今のDNSでは見つからない。意図して足したものか確かめる")
        rep.fact("新しいDNSとの突き合わせ", "一致 %d件 / 新しいDNSの登録 %d件" % (same, sum(len(v) for v in zone.values())))
    else:
        rep.gap("すでにCloudflareのDNSが使われているため、突き合わせは切り替え前の確認にならない")
    if failed:
        rep.gap("引けなかった名前: %d件(%s)" % (len(failed), ", ".join(failed[:5])))
    rep.gap("名前を知らないレコードは見つけられない。今の管理会社の画面にあるレコード一覧と、1行ずつ見比べる")
    rep.notes = ["外から見えるDNSだけを調べている。設定は何も変えていない",
                 "メールソフトに登録したサーバー名(mail.example.com など)がこのドメインの名前なら、その名前も残す必要がある"]
    code = finish(rep, out)
    order = lambda kv: (kv[0][0] != domain, kv[0][0], kv[0][1])
    lines = ["; %s の切り替え前のDNS(%s に外から見えたもの)。戻すときの控え" % (domain, dt.datetime.now().astimezone().isoformat(timespec="minutes"))]
    for (n, k), vals in sorted(now.items(), key=order):
        for v in sorted(vals):
            lines.append("%s.\t%d\tIN\t%s\t%s" % (n, ttls.get((n, k), 0), k, json.dumps(v, ensure_ascii=False) if k == "TXT" else v))
    (out / "dns-before.txt").write_text("\n".join(lines) + "\n", "utf-8")
    print("今のDNSの控え: %s" % (out / "dns-before.txt"))
    return code


# ---------------------------------------------------------------- certificates

CF_CAS = ("letsencrypt.org", "pki.goog", "ssl.com")  # Cloudflareが証明書の発行に使う会社のCAA値
TLS_WHY = {10: ("HIGH", "期限が切れている"), 18: ("HIGH", "自分で作った証明書(自己署名)で、ブラウザに警告が出る"),
           19: ("HIGH", "信頼されていない発行元の証明書"), 20: ("MEDIUM", "発行元をたどれない(中間証明書の入れ忘れなど)"),
           21: ("MEDIUM", "発行元をたどれない(中間証明書の入れ忘れなど)"), 62: ("HIGH", "この名前用の証明書ではない")}


def tls_get(host, port, ip=None, check_name=True):
    """TLSでつなぎ、(証明書, HSTSの値) を返す。443番だけは見出し(HEAD)も1回読む。"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = check_name
    with socket.create_connection((ip or host, port), timeout=15) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        cert, hsts = s.getpeercert(), ""
        if port == 443:
            s.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n" % (host, UA)).encode())
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 65536:
                part = s.recv(8192)
                if not part:
                    break
                head += part
            m = re.search(rb"^strict-transport-security:\s*([^\r\n]+)", head, re.I | re.M)
            hsts = m.group(1).decode("latin-1") if m else ""
        return cert, hsts


def has_ca():
    """発行元の一覧がないPythonでは、正しい証明書まで「たどれない」と出てしまう。"""
    p = ssl.get_default_verify_paths()
    return bool(ssl.create_default_context().cert_store_stats()["x509_ca"] or p.cafile or p.capath and any(Path(p.capath).glob("*")))


def cmd_cert(a):
    out = safe_out(a.out)
    if not has_ca():
        raise SystemExit("このPythonには、信頼する発行元の一覧がありません。Macでpython.orgから入れた場合は、"
                         "「アプリケーション」の Python フォルダにある Install Certificates.command を実行してください")
    rep = Report("証明書 確認レポート", ", ".join(a.host))
    if a.ip:
        try:
            ipaddress.ip_address(a.ip)
        except ValueError:
            raise SystemExit("--ip はIPアドレスで指定してください: %s" % a.ip)
    targets = []
    for h in a.host:
        name, _, port = h.strip().lower().partition(":")
        try:
            name = name.rstrip(".").encode("idna").decode()
        except UnicodeError:
            name = ""
        if not HOSTNAME.match(name) or port and not (port.isdigit() and 0 < int(port) < 65536):
            raise SystemExit("www.example.com か mail.example.com:993 の形で指定してください: %s" % h)
        targets.append((name, int(port or 443)))
    now = dt.datetime.now(dt.timezone.utc)
    seen = 0
    for host, port in dict.fromkeys(targets):
        where = host if port == 443 else "%s:%d" % (host, port)
        rep.contacted.append("%s:%d%s" % (host, port, " (%s)" % a.ip if a.ip else ""))
        cert = None
        try:
            cert, hsts = tls_get(host, port, a.ip)
        except ssl.SSLCertVerificationError as e:
            sev, why = TLS_WHY.get(e.verify_code, ("HIGH", "正しい証明書として確かめられない"))
            if e.verify_code == 62:
                try:
                    cert, hsts = tls_get(host, port, a.ip, check_name=False)
                except (OSError, ValueError):
                    pass
            names = [v for k, v in (cert or {}).get("subjectAltName", ()) if k == "DNS"]
            rep.add(sev, "証明書", where, why, "この証明書の名前: " + ", ".join(names[:5]) if names else e.verify_message or "")
        except (OSError, ValueError) as e:
            rep.gap("つながらない、またはTLSを使っていない: %s (%s)" % (where, e))
            continue
        seen += 1
        if not cert:
            continue
        flat = lambda k: {n: v for rdn in cert.get(k, ()) for n, v in rdn}
        start, end = (dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert[k]), dt.timezone.utc) for k in ("notBefore", "notAfter"))
        left, life = (end - now).days, (end - start).days
        names = [v.lower() for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        issuer = flat("issuer")
        rep.fact(where, "発行元 %s / 期限 %s(あと%d日、全%d日) / 名前 %s%s" % (
            issuer.get("organizationName") or issuer.get("commonName", "不明"), end.astimezone().strftime("%Y-%m-%d"), left, life,
            ", ".join(names[:6]), " ほか%d件" % (len(names) - 6) if len(names) > 6 else ""))
        if 0 <= left < max(3, min(21, life * 0.2)):
            rep.add("MEDIUM", "期限", where, "期限が近い。自動更新が動いているか確かめる。DNSの切り替えと重なると、更新に失敗することがある", "あと%d日" % left)
        if life > 100:
            rep.add("INFO", "証明書の種類", where, "期限の長い証明書。買ったものか、手で更新しているものの可能性。引っ越し先では新しく作るので、更新の手配を止めてよいか確かめる", "全%d日" % life)
        org = flat("subject").get("organizationName")
        if org:
            rep.add("INFO", "証明書の種類", where, "会社名の入った証明書。Cloudflareが自動で作る証明書には、会社名は入らない", org)
        if re.search(r"max-age\s*=\s*\"?[1-9]", hsts, re.I):
            wide = "includesubdomains" in hsts.lower()
            rep.add("MEDIUM" if wide else "INFO", "https必須(HSTS)", where, "一度開いた人のブラウザは、https以外で開かなくなる。証明書ができる前に切り替えると、表示できない" +
                    ("。この設定は、すべてのサブドメインに効く" if wide else ""), hsts)
        others = sorted(set(names) - {h for h, _ in targets})
        if others:
            rep.add("INFO", "同じ証明書の名前", where, "この証明書には、ほかの名前も入っている。引っ越しの対象か、もう使っていないかを確かめる", ", ".join(others[:12]))
    if not seen:
        rep.gap("1つも証明書を読めなかった")
    if port_help := [w for w in a.host if w.lower().startswith(("mail.", "imap.", "smtp.", "pop.")) and ":" not in w]:
        rep.gap("メール用の証明書は443番では分からない。%s:993 のように、メールソフトに設定した番号を付けて調べる" % port_help[0])
    rep.notes = ["外から見える証明書だけを調べている。証明書も設定も変えていない", "古い秘密鍵は引き継がない。引っ越し先で新しく作る"]
    return finish(rep, out)


# ---------------------------------------------------------------- HTML helpers

class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.scripts, self.frames, self.forms, self.jumps = [], [], [], [], []

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        rel = a.get("rel", "").lower()
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag in ("iframe", "frame") and a.get("src"):
            self.frames.append(a["src"])
        if tag == "form":
            self.forms.append((a.get("method", "get").lower(), a.get("action", "")))
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.jumps.append(re.sub(r"^[^;,]*[;,]?\s*(?:url\s*=)?\s*['\"]?", "", a.get("content", ""), flags=re.I).strip("'\" "))
        if tag == "base" and a.get("href"):
            self.jumps.append(a["href"])
        if tag == "link" and re.search(r"dns-prefetch|preconnect|edituri|shortlink|api\.w\.org|pingback|alternate", rel):
            return
        for k in ("href", "src", "data-src", "poster"):
            if a.get(k):
                self.links.append(a[k])
        for k in ("srcset", "data-srcset", "imagesrcset"):
            self.links += [x.split()[0] for x in a.get(k, "").split(",") if x.split()]
        self.links += css_urls(a.get("style", ""))
        if tag == "meta" and a.get("property", "").startswith("og:image"):
            self.links.append(a.get("content", ""))


def css_urls(text):
    return [u.strip(" '\"") for u in re.findall(r"url\(([^)]{1,2000})\)", text, re.I)] + re.findall(r"@import\s+['\"]([^'\"]+)['\"]", text, re.I)


def parse_html(data):
    p = Links()
    try:
        p.feed(data.decode("utf-8", "replace") if isinstance(data, bytes) else data)
    except Exception:  # 壊れたHTMLでも読めた分は使う
        pass
    return p


ASSET_EXT = r"\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|mp4|webm|mp3|pdf|json|wasm)"


def asset_urls(body, hosts):
    """importmap や設定用JSONなど、タグの属性以外に書かれた自サイトのファイルURL。"""
    text = html.unescape(body.decode("utf-8", "replace")).replace("\\/", "/")
    return [u for u in re.findall(r"""https?://[^\s"'<>()\\]+?""" + ASSET_EXT + r"""(?:\?[^\s"'<>()\\]*)?(?=["'\s<>)\\])""", text, re.I) if urllib.parse.urlsplit(u).netloc.lower() in hosts]


def host_of(url):
    try:
        return (urllib.parse.urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def external_hosts(data):
    p = parse_html(data)
    return [h for h in map(host_of, p.scripts) if h], [h for h in map(host_of, p.frames) if h]


# ---------------------------------------------------------------- carry

CARRY_TYPES = {"post", "page", "attachment", "nav_menu_item", "wp_block"}
CARRY_TAX = {"category", "post_tag", "nav_menu", "post_format"}
CARRY_META = re.compile(r"^(_thumbnail_id|_wp_attached_file|_wp_attachment_image_alt|_menu_item_(type|menu_item_parent|object_id|object|target|classes|xfn|url))$")
CARRY_STATUS = {"publish", "draft", "private", "future", "pending"}
CARRY_EXT = re.compile(r"\.(jpe?g|png|gif|webp|avif|bmp|ico|heic|pdf|mp[34]|m4[av]|mov|webm|ogg|wav|docx?|xlsx?|pptx?|csv|txt|vtt)$", re.I)
CARRY_MAGIC = {
    "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",), "png": (b"\x89PNG\r\n\x1a\n",), "gif": (b"GIF87a", b"GIF89a"), "bmp": (b"BM",),
    "ico": (b"\0\0\1\0", b"\x89PNG"), "pdf": (b"%PDF-",), "webm": (b"\x1a\x45\xdf\xa3",), "ogg": (b"OggS",), "webp": (b"RIFF",), "wav": (b"RIFF",),
    "mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"\xff\xfa"),
    **{e: (b"PK\x03\x04",) for e in ("docx", "xlsx", "pptx")}, **{e: (b"\xd0\xcf\x11\xe0",) for e in ("doc", "xls", "ppt")}}
CARRY_FTYP = {"mp4", "m4a", "m4v", "mov", "avif", "heic"}
SHORTCODE = re.compile(r"\[(?!caption|gallery|audio|video|embed|playlist)([a-z][\w-]+)(?:\s+[\w-]+=[^\]]*)\]", re.I)
EMBED_JS = {"platform.twitter.com", "platform.x.com", "www.instagram.com", "www.tiktok.com"}
EMBED_FRAME = re.compile(r"^(?:www\.youtube(?:-nocookie)?\.com|player\.vimeo\.com|open\.spotify\.com|w\.soundcloud\.com|maps\.google\.(?:com|co\.jp)|www\.google\.(?:com|co\.jp)|calendar\.google\.com|docs\.google\.com|embed\.nicovideo\.jp|hatenablog-parts\.com|note\.com)$")
HTML_TAG = re.compile(r"""<(/?)([a-zA-Z][\w:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>""")
HTML_ATTR = re.compile(r"""([^\s"'>/=]+)(\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?""")
DROP_WHOLE = re.compile(r"<(script|object|applet|form|frameset|template|svg|math|style)\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</\1\s*>|\Z)", re.I | re.S)
DROP_TAG = {"script", "object", "applet", "form", "embed", "base", "meta", "link", "frame", "frameset", "input", "button", "textarea", "select", "option", "template", "svg", "math", "animate", "set", "use", "foreignobject",
            "style", "noscript", "title", "xmp", "noembed", "noframes", "plaintext", "html", "head", "body"}  # 後ろの行は、中の文字の読み方が変わる要素
WP_COMMENT = re.compile(r"<!--\s*(?:/?wp:[a-z][^<>]*?|more[^<>]*?|nextpage|noteaser)\s*/?-->")
LOOSE = re.compile(HTML_TAG.pattern + r"|<!--[^<>]*?-->|<(?=[a-zA-Z/!?])")
HIDDEN_LINK = re.compile(r"<(div|span|p|ul|section)\b[^>]{0,300}(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|em)|font-size\s*:\s*0(?![.\d]))[^>]*>(?:(?!<\1\b|</\1>).)*?<a\s[^>]*https?:(?:(?!<\1\b|</\1>).)*</\1>", re.I | re.S)
URL_ATTR = {"href", "src", "action", "formaction", "poster", "background", "xlink:href", "data", "cite", "longdesc", "srcset"}


def bad_url(v):
    v = re.sub(r"[\x00-\x20\u200b]+", "", html.unescape(v)).lower()
    return bool(re.match(r"(?:javascript|vbscript|livescript|mocha|data:(?!image/(?:png|jpe?g|gif|webp)))", v))


class StillActive(HTMLParser):
    """掃除したあとの確認。ブラウザに近い読み方で、動くものが残っていないかを見る。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.bad = False

    def handle_starttag(self, tag, attrs):
        d = {k: v or "" for k, v in attrs}
        host = host_of(d.get("src", "")) or ""
        if tag == "script":
            self.bad |= host not in EMBED_JS
        elif tag == "iframe":
            self.bad |= not EMBED_FRAME.match(host) or "srcdoc" in d
        elif tag in DROP_TAG:
            self.bad = True
        self.bad |= any(k.startswith("on") or (k in URL_ATTR and bad_url(v)) for k, v in d.items())

    handle_startendtag = handle_starttag


def clean_html(text, log):
    """本文から動くものを取り除く。迷うものは残さない。log(種類, 抜き書き)"""
    keep = []

    def whole(m):
        if m.group(1).lower() == "script":
            tag = HTML_TAG.match(m.group())
            src = re.search(r"""\ssrc\s*=\s*["']?([^"'\s>]+)""", tag.group(3), re.I) if tag else None
            if src and host_of(html.unescape(src.group(1))) in EMBED_JS and not re.sub(r"</?script[^>]*>", "", m.group(), flags=re.I).strip():
                keep.append('<script async src="%s"></script>' % html.escape(html.unescape(src.group(1)), quote=True))
                return "\x01%d\x01" % (len(keep) - 1)
        log({"script": "スクリプト", "form": "送信フォーム"}.get(m.group(1).lower(), "埋め込みの部品"), m.group())
        return ""

    def tag(m):
        end, name, attrs = m.group(1), m.group(2).lower(), m.group(3)
        if name in DROP_TAG:
            if not end:
                log("埋め込みの部品", m.group())
            return ""
        if end:
            return m.group()
        if name == "iframe":
            src = re.search(r"""\ssrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", attrs, re.I)
            url = html.unescape(next((g for g in src.groups() if g), "")) if src else ""
            if not EMBED_FRAME.match(host_of(url) or "") or re.search(r"\ssrcdoc\b", attrs, re.I):
                log("外部ページの埋め込み", m.group())
                return "\x02"

        def attr(a):
            k = a.group(1).lower()
            v = (a.group(2) or "").split("=", 1)[-1].strip().strip("\"'")
            if k.startswith("on") or k in ("srcdoc", "formaction") or (k in URL_ATTR and bad_url(v)):
                log("動く属性", a.group())
                return ""
            return a.group()
        new = HTML_ATTR.sub(attr, attrs)
        return m.group() if new == attrs else "<%s%s>" % (m.group(2), new)

    def php(m):
        log("PHPのコード", m.group())
        return ""

    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\ud800-\udfff]", "", text)
    text = re.sub(r"<\?(?:php\b|=).*?(?:\?>|\Z)", php, text, flags=re.I | re.S)
    before = None
    while before != text:  # 取り除いた結果、つながって新しいタグになるものがなくなるまで
        before = text
        text = re.sub(r"<!--.*?(?:--!?>|\Z)", lambda m: m.group() if WP_COMMENT.fullmatch(m.group()) else "", text, flags=re.S)
        text = DROP_WHOLE.sub(whole, text)
        text = HTML_TAG.sub(tag, text)
        text = re.sub(r"\x02(?:\s*</iframe\s*>)?", "", text, flags=re.I)

    def hidden(m):
        log("見えないリンク", m.group())
        return ""
    text = HIDDEN_LINK.sub(hidden, text)
    text = LOOSE.sub(lambda m: "&lt;" if m.group() == "<" else m.group(), text)  # 閉じていないタグは、ただの文字にする
    text = re.sub(r"\x01(\d+)\x01", lambda m: keep[int(m.group(1))], text)
    p = StillActive()
    p.feed(text)
    p.close()
    if p.bad or re.search(r"\\u003c\s*(?:script|iframe|img|svg)", text, re.I):
        log("読み切れない書き方", text)
        return html.escape(re.sub(r"<!--.*?-->|<[^>]*>?", "", text, flags=re.S)), True
    return text, False


def media_problem(rel, p):
    """持っていける画像・文書なら None。だめなら理由。"""
    name = rel.rsplit("/", 1)[-1]
    if name.startswith(".") or PHP_EXT.search(name) or SERVER_EXT.search(name):
        return "プログラムか設定"
    if not CARRY_EXT.search(name):
        return "画像・文書以外"
    try:
        data = p.read_bytes()
    except OSError:
        return "読めない"
    ext = name.rsplit(".", 1)[-1].lower()
    if ext in CARRY_FTYP:
        ok = data[4:8] in (b"ftyp", b"moov", b"wide", b"mdat")
    else:
        ok = ext not in CARRY_MAGIC or data.startswith(CARRY_MAGIC[ext])
    if not ok:
        return "拡張子と中身が違う"
    if PHP_TAG.search(data) or re.search(rb"<script\s+language\s*=\s*['\"]?php", data, re.I):
        return "中にPHPのコードがある"
    if ext in ("txt", "csv", "vtt") and re.search(rb"<(?:script|html|iframe)\b", data, re.I):
        return "中にHTMLがある"
    if ext == "pdf" and re.search(rb"/(?:JavaScript|JS|Launch|EmbeddedFile)\b", data):
        return "動く部品が入ったPDF"
    return None


def cmd_carry(a):
    """新しいWordPressへ持っていけるものだけを取り出す。人が判断しなくてよいように、迷うものは置いていく。"""
    root = Path(a.root).resolve()
    if not root.is_dir():
        raise SystemExit("フォルダがありません: %s" % root)
    sql = Path(a.sql)
    if not sql.is_file():
        raise SystemExit("DBダンプがありません: %s" % sql)
    out = safe_out(a.out, root)
    if out.exists() and any(out.iterdir()):
        raise SystemExit("出力先が空ではありません: %s" % out)
    cfg = next((p for p in (root / "wp-config.php", root.parent / "wp-config.php") if p.is_file()), None)
    m = re.search(rb"\$table_prefix\s*=\s*['\"](\w+)['\"]", cfg.read_bytes()) if cfg else None
    prefix = a.prefix or (m.group(1).decode() if m else None)
    tables = {}
    print("[1/3] DBを読む")
    try:
        with (gzip.open if sql.name.endswith(".gz") else open)(sql, "rb") as fh:
            data = fh.read()
        for t, row in parse_dump(data):
            if t != "!":
                tables.setdefault(t, []).append(row)
    except (ValueError, EOFError, OSError) as e:
        raise SystemExit("DBダンプを最後まで読めませんでした。取り直してください: %s" % e)
    found = sorted(t[:-7] for t in tables if t.endswith("options") and t[:-7] + "posts" in tables)
    if prefix is None and len(found) == 1:
        prefix = found[0]
    if prefix not in found:
        raise SystemExit("DBの中のどのWordPressか分かりません。--prefix で指定してください(候補: %s)" % (", ".join(found) or "なし"))

    def rows(t):
        return [{k: (v or b"").decode("utf-8", "replace") for k, v in r.items()} for r in tables.get(prefix + t, [])]
    opts = {r["option_name"]: r["option_value"] for r in rows("options") if "option_name" in r}
    base = opts.get("home") or opts.get("siteurl") or ""
    own = {h for h in (host_of(opts.get("home", "")), host_of(opts.get("siteurl", ""))) if h}
    if not own:
        raise SystemExit("DBからサイトのURLを読めませんでした")
    terms = {r["term_id"]: r for r in rows("terms")}
    tt = {r["term_taxonomy_id"]: {**terms.get(r["term_id"], {"name": "", "slug": ""}), **r} for r in rows("term_taxonomy")}
    rel_of, metas, comments = {}, {}, {}
    for r in rows("term_relationships"):
        rel_of.setdefault(r["object_id"], []).append(r["term_taxonomy_id"])
    for r in rows("postmeta"):
        if CARRY_META.match(r["meta_key"]):
            metas.setdefault(r["post_id"], []).append((r["meta_key"], r["meta_value"]))
    for r in rows("comments"):
        if r.get("comment_approved") == "1" and r.get("comment_type") in ("", "comment"):
            comments.setdefault(r["comment_post_ID"], []).append(r)
    users = {r["ID"]: r for r in rows("users")}

    print("[2/3] 画像と文書を選ぶ")
    out.mkdir(parents=True, exist_ok=True)
    up, kept, left = root / "wp-content/uploads", set(), []
    if up.is_dir():
        for rel, p in walk(up, Report("carry", up)):
            why = media_problem(rel, p)
            if why:
                if not (why == "プログラムか設定" and p.name == "index.php" and p.stat().st_size < 100):
                    left.append((why, rel))
                continue
            rel = unicodedata.normalize("NFC", rel)  # macOSでは「が」などの表し方が変わり、DBの名前と合わなくなる
            dest = out / "uploads" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, dest)
            kept.add(rel)

    print("[3/3] 記事を選んで掃除する")
    cut, held, skipped, items, n, used, broken, frames, parts = [], [], Counter(), [], Counter(), set(), [], set(), []
    xml_bad = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\ud800-\udfff]")
    cd = lambda s: "<![CDATA[" + xml_bad.sub("", s).replace("]]>", "]]]]><![CDATA[>") + "]]>"
    esc = lambda s: html.escape(xml_bad.sub("", s), quote=False)
    plain = lambda s: re.sub(r"<[^>]*>?", "", s)
    media = a.media_url.rstrip("/") if a.media_url else None
    for r in sorted(rows("posts"), key=lambda r: int(r["ID"])):
        kind, st, title = r["post_type"], r["post_status"], plain(r["post_title"])
        if kind not in CARRY_TYPES:
            if kind != "revision" and st not in ("auto-draft", "trash"):
                skipped[kind] += 1
            continue
        if kind != "attachment" and st not in CARRY_STATUS:
            continue
        meta = metas.get(r["ID"], [])
        url = ""
        if kind == "attachment":
            f = unicodedata.normalize("NFC", dict(meta).get("_wp_attached_file", ""))
            if f not in kept:
                broken.append(f or title)
                continue
            url = (media or base.rstrip("/") + "/wp-content/uploads") + "/" + urllib.parse.quote(f)
        where = "%s「%s」" % (r["ID"], clean(title, 40))
        log = lambda what, text, where=where: cut.append((where, what, clean(text, 100)))
        body, b1 = clean_html(r["post_content"], log)
        exc, b2 = clean_html(r["post_excerpt"], log)
        frames.update(external_hosts(body.encode())[1])
        spam = SPAM.search(title + " " + body)
        away = [h for h in URL_HOST.findall(body) if h.lower() not in own and not COMMON_HOST.search(h)]
        if kind in ("post", "page") and SHORTCODE.search(body):
            parts.append((where, ", ".join(sorted(set(m.group(1) for m in SHORTCODE.finditer(body)))[:5])))
        if kind in ("post", "page", "wp_block") and st in ("publish", "future") and (b1 or b2 or (spam and away)):
            st = "draft"
            held.append((where, "読み切れない書き方があった" if b1 or b2 else "「%s」と外部リンクがある" % clean(spam.group(), 20)))
        u = users.get(r["post_author"])
        used.add(r["post_author"]) if u else None
        cats = "".join('<category domain="%s" nicename="%s">%s</category>' % (tt[t]["taxonomy"], html.escape(tt[t]["slug"]), cd(plain(tt[t]["name"])))
                       for t in rel_of.get(r["ID"], []) if t in tt and tt[t]["taxonomy"] in CARRY_TAX)
        ms = "".join("<wp:postmeta><wp:meta_key>%s</wp:meta_key><wp:meta_value>%s</wp:meta_value></wp:postmeta>" % (k, cd(v))
                     for k, v in meta if not (k == "_menu_item_url" and bad_url(v)))
        cs = ""
        for c in comments.get(r["ID"], []) if kind in ("post", "page") else []:
            text, bad = clean_html(c["comment_content"], log)
            if bad or SPAM.search(text):
                continue
            n["comment"] += 1
            web = c.get("comment_author_url", "")
            cs += ("<wp:comment><wp:comment_id>%s</wp:comment_id><wp:comment_author>%s</wp:comment_author><wp:comment_author_email>%s</wp:comment_author_email>"
                   "<wp:comment_author_url>%s</wp:comment_author_url><wp:comment_date>%s</wp:comment_date><wp:comment_date_gmt>%s</wp:comment_date_gmt>"
                   "<wp:comment_content>%s</wp:comment_content><wp:comment_approved>1</wp:comment_approved><wp:comment_type></wp:comment_type>"
                   "<wp:comment_parent>%s</wp:comment_parent><wp:comment_user_id>0</wp:comment_user_id></wp:comment>") % (
                       int(c["comment_ID"]), cd(plain(c["comment_author"])), cd(c.get("comment_author_email", "")),
                       esc("" if bad_url(web) else web), esc(c["comment_date"]), esc(c["comment_date_gmt"]), cd(text), int(c.get("comment_parent") or 0))
        n[kind] += 1
        items.append(
            "<item><title>%s</title><link>%s</link><dc:creator>%s</dc:creator><guid isPermaLink=\"false\">%s</guid><description></description>"
            "<content:encoded>%s</content:encoded><excerpt:encoded>%s</excerpt:encoded><wp:post_id>%d</wp:post_id><wp:post_date>%s</wp:post_date>"
            "<wp:post_date_gmt>%s</wp:post_date_gmt><wp:post_modified>%s</wp:post_modified><wp:comment_status>%s</wp:comment_status><wp:ping_status>closed</wp:ping_status>"
            "<wp:post_name>%s</wp:post_name><wp:status>%s</wp:status><wp:post_parent>%d</wp:post_parent><wp:menu_order>%d</wp:menu_order>"
            "<wp:post_type>%s</wp:post_type><wp:post_password>%s</wp:post_password><wp:is_sticky>%d</wp:is_sticky>%s%s%s%s</item>" % (
                cd(title), esc(base), "writer-%d" % int(r["post_author"]) if u else "", esc(r["guid"]), cd(body), cd(exc), int(r["ID"]), esc(r["post_date"]),
                esc(r["post_date_gmt"]), esc(r["post_modified"]), esc(r["comment_status"]), cd(r["post_name"]), st, int(r["post_parent"] or 0),
                int(r["menu_order"] or 0), kind, cd(r["post_password"]), bool(re.search(r"i:%s;[}i]" % r["ID"], opts.get("sticky_posts", ""))),
                "<wp:attachment_url>%s</wp:attachment_url>" % esc(url) if url else "", cats, ms, cs))
    head = ['<?xml version="1.0" encoding="UTF-8" ?>\n<rss version="2.0" xmlns:excerpt="http://wordpress.org/export/1.2/excerpt/" '
            'xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:wfw="http://wellformedweb.org/CommentAPI/" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:wp="http://wordpress.org/export/1.2/">\n<channel>'
            "<title>%s</title><link>%s</link><description></description><language>ja</language><wp:wxr_version>1.2</wp:wxr_version>"
            "<wp:base_site_url>%s</wp:base_site_url><wp:base_blog_url>%s</wp:base_blog_url>" % (esc(plain(opts.get("blogname", ""))), esc(base), esc(base), esc(base))]
    for uid in sorted(used, key=int):  # 権限、メール、パスワード、ログイン名は入れない
        head.append("<wp:author><wp:author_id>%d</wp:author_id><wp:author_login>%s</wp:author_login><wp:author_email></wp:author_email>"
                    "<wp:author_display_name>%s</wp:author_display_name></wp:author>" % (int(uid), cd("writer-%d" % int(uid)), cd("" if users[uid]["display_name"] == users[uid]["user_login"] else plain(users[uid]["display_name"]))))
    slug_of = {t["term_id"]: t["slug"] for t in tt.values()}
    for t in tt.values():
        name, slug, desc = cd(plain(t["name"])), cd(t["slug"]), cd(plain(t.get("description", "")))
        if t["taxonomy"] == "category":
            head.append("<wp:category><wp:term_id>%d</wp:term_id><wp:category_nicename>%s</wp:category_nicename><wp:category_parent>%s</wp:category_parent>"
                        "<wp:cat_name>%s</wp:cat_name><wp:category_description>%s</wp:category_description></wp:category>" % (int(t["term_id"]), slug, cd(slug_of.get(t["parent"], "")), name, desc))
        elif t["taxonomy"] == "post_tag":
            head.append("<wp:tag><wp:term_id>%d</wp:term_id><wp:tag_slug>%s</wp:tag_slug><wp:tag_name>%s</wp:tag_name><wp:tag_description>%s</wp:tag_description></wp:tag>" % (int(t["term_id"]), slug, name, desc))
        elif t["taxonomy"] == "nav_menu":
            head.append("<wp:term><wp:term_id>%d</wp:term_id><wp:term_taxonomy>nav_menu</wp:term_taxonomy><wp:term_slug>%s</wp:term_slug><wp:term_name>%s</wp:term_name></wp:term>" % (int(t["term_id"]), slug, name))
    (out / "wordpress.xml").write_text("\n".join(head + items) + "\n</channel>\n</rss>\n", "utf-8")

    # 入れ直すもの
    sums, plugins = Checksums(offline=a.offline), []
    active = set(re.findall(r's:\d+:"([^"]+\.php)"', opts.get("active_plugins", "")))
    for slug in sorted({x.split("/")[0].removesuffix(".php") for x in active}):
        s = sums.plugin_status(slug)
        plugins.append((slug, "公式になし、または確認できない。入手元から入れ直す" if not s or not (s["closed"] or s["version"]) else
                        "公式で配布停止。使わない" if s["closed"] else "公式から入れ直す(最新 %s)" % clean(s["version"], 20)))
    ok = [s for s, w in plugins if w.startswith("公式から")]
    page = {r["ID"]: plain(r["post_title"]) for r in rows("posts") if r["post_type"] == "page"}
    md = ["# 持っていくものと、置いていくもの", "",
          "確認の作業は要りません。迷うものは、機械が置いていくか、下書きにしています。", "",
          "## 持っていく", "",
          "- `wordpress.xml`: 記事 %d、固定ページ %d、画像などの登録 %d、メニューの項目 %d、コメント %d" % (n["post"], n["page"], n["attachment"], n["nav_menu_item"], n["comment"]),
          "- `uploads/`: 画像と文書 %d個" % len(kept), "", "## 新しく入れ直す", ""]
    md += ["- %s: %s" % (md_text(s), w) for s, w in plugins] or ["- 有効なプラグインなし"]
    md += ["- テーマ: %s" % md_text(opts.get("stylesheet", "不明")), "", "## 新しいWordPressで設定する値", "",
           "- サイト名: %s" % md_text(opts.get("blogname", "")), "- キャッチフレーズ: %s" % md_text(opts.get("blogdescription", "")),
           "- パーマリンク: %s" % md_text(opts.get("permalink_structure") or "基本"),
           "- トップページ: %s" % (("固定ページ「%s」" % md_text(page.get(opts.get("page_on_front"), "不明"))) if opts.get("show_on_front") == "page" else "最新の投稿"), ""]
    if held:
        md += ["## 下書きにした記事(%d件)" % len(held), "", "公開はされません。必要な記事だけ、あとで見て公開してください。", ""] + ["- %s: %s" % (md_text(w), md_text(x)) for w, x in held] + [""]
    if cut:
        md += ["## 本文から取り除いたもの(%d件)" % len(cut), ""] + ["- %s: %s `%s`" % (md_text(w), k, x.replace("`", "'")) for w, k, x in cut[:300]] + [""]
    if parts:
        md += ["## プラグインの部品が入っているページ(%d件)" % len(parts), "", "フォームなどです。プラグインを入れ直すまで動きません。`preview` では、その部分だけを隠します。", ""] + ["- %s: %s" % (md_text(w), md_text(x)) for w, x in parts] + [""]
    md += ["## 置いていくもの", "", "- PHP、.htaccess、wp-config.php、管理者のアカウントとパスワード、プラグインの設定"]
    md += ["- 画像置き場の中の「%s」: %d個" % (k, c) for k, c in Counter(w for w, _ in left).most_common()]
    md += ["- 移せない種類のデータ(%s): %d件" % (md_text(k), c) for k, c in skipped.most_common()]
    if broken:
        md += ["- 登録はあるが、ファイルがないか持っていけない画像: %d件" % len(broken)]
    if left:
        md += ["", "### 画像置き場から外したファイル", ""] + ["- %s: %s" % (w, md_text(f)) for w, f in left[:300]]
    (out / "carry.md").write_text("\n".join(md) + "\n", "utf-8")
    if ok:
        (out / "plugins.txt").write_text("\n".join(ok) + "\n", "utf-8")
    # 組み立てに使う値。秘密の値は入れない
    m = re.search(r's:18:"nav_menu_locations";a:\d+:\{([^{}]*)\}', opts.get("theme_mods_" + opts.get("stylesheet", ""), ""))
    menus = {k: slug_of[i] for k, i in re.findall(r's:\d+:"([\w-]+)";i:(\d+);', m.group(1)) if i in slug_of} if m else {}
    front = opts.get("show_on_front") == "page"
    keep = ("blogname", "blogdescription", "permalink_structure", "timezone_string", "gmt_offset", "date_format", "time_format", "posts_per_page")
    (out / "site.json").write_text(json.dumps({
        **{k: html.unescape(plain(opts.get(k, ""))) for k in keep}, "theme": opts.get("stylesheet", ""), "hosts": sorted(own), "menus": menus,
        "front_page": int(opts.get("page_on_front") or 0) if front else 0, "posts_page": int(opts.get("page_for_posts") or 0) if front else 0,
        "embeds": sorted(frames)}, ensure_ascii=False, indent=2) + "\n", "utf-8")
    print("持っていく: 記事 %d / 固定ページ %d / 画像と文書 %d" % (n["post"], n["page"], len(kept)))
    print("自動で外した: ファイル %d / 本文の中 %d / 下書きにした記事 %d" % (len(left), len(cut), len(held)))
    print("取り込むファイル: %s\n内訳: %s" % (out / "wordpress.xml", out / "carry.md"))
    return 0


def md_text(s):
    return re.sub(r"([\\`*_{}\[\]<>|#!])", r"\\\1", clean(s, 120))


# ---------------------------------------------------------------- export

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


SKIP_PATH = re.compile(r"^/(wp-admin|wp-json|wp-login\.php|xmlrpc\.php|wp-cron\.php|wp-comments-post\.php|cgi-bin)(/|$)|/feed/?$|/trackback/?$|/embed/?$|\.php$", re.I)
STRIP_HEAD = re.compile(rb"<meta name=[\"']generator[\"'][^>]*>\s*|<link[^>]*(?:EditURI|api\.w\.org|wp-json|xmlrpc\.php)[^>]*>\s*", re.I)


AGO = re.compile(r'(<time\b[^>]*\bdatetime="(\d{4})-(\d\d)-(\d\d)[^"]*"[^>]*>\s*(?:<a\b[^>]*>\s*)?)'
                 r"(\d+\s*(?:秒|分|時間|日|週間|週|か月|ヶ月|カ月|年)(?:前|後)|\d+ \w+ (?:ago|from now))(?=\s*(?:</a>\s*)?</time>)", re.I)


def fix_ago(body):
    """「6分前」のような表示は書き出した時点で固まってしまうので、日付に置き換える。(本文, 件数)"""
    text = body.decode("utf-8", "surrogateescape")
    ja = re.search(r'<html[^>]*\blang="ja', text, re.I)
    text, n = AGO.subn(lambda m: m.group(1) + ("%s年%d月%d日" % (m.group(2), int(m.group(3)), int(m.group(4))) if ja else "-".join(m.group(2, 3, 4))), text)
    return text.encode("utf-8", "surrogateescape"), n


def save_name(path, is_html):
    name = urllib.parse.unquote(path)
    if "\0" in name or "\\" in name or any(s in (".", "..") for s in name.split("/")) or re.search(r"%2f|%00", path, re.I):
        return None
    name = name.lstrip("/")
    if name == "" or name.endswith("/"):
        return name + "index.html"
    if is_html and not re.search(r"\.html?$", name, re.I):
        return name + "/index.html"
    return name


def cmd_export(a):
    origin = urllib.parse.urlsplit(a.origin.rstrip("/"))
    if origin.scheme not in ("http", "https") or not origin.hostname:
        raise SystemExit("--origin は http://127.0.0.1:8080 の形で指定してください")
    pub = urllib.parse.urlsplit(a.public.rstrip("/"))
    if pub.scheme != "https" or not pub.hostname or pub.path:
        raise SystemExit("--public は https://www.example.com の形で指定してください")
    cms = (a.host or origin.netloc).lower()
    out = Path(a.out).resolve()
    if out.exists() and any(out.iterdir()):
        raise SystemExit("書き出し先が空ではありません: %s" % out)
    out.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))
    own = {cms, cms.split(":")[0], origin.netloc.lower(), pub.netloc.lower()}
    old = sorted({cms, origin.netloc.lower()} - {pub.netloc.lower()}, key=len, reverse=True)

    def fetch(path):
        h = {"User-Agent": UA, "Host": cms}
        if a.host:
            h["X-Forwarded-Proto"] = "https"
        try:
            with opener.open(urllib.request.Request("%s://%s%s" % (origin.scheme, origin.netloc, path), headers=h), timeout=60) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def rewrite(body):
        for h in old:
            for q in (h.encode(), h.replace(":", "%3A").encode()):
                body = re.sub(rb"https?:((?:\\?/){2})" + re.escape(q) + rb"(?![\w.-])", lambda m: b"https:" + m.group(1) + pub.netloc.encode(), body)
                body = re.sub(rb"https?%3A%2F%2F" + re.escape(q), b"https%3A%2F%2F" + pub.netloc.encode(), body, flags=re.I)
                body = re.sub(rb"(?<![:\w])//" + re.escape(q) + rb"(?![\w.-])", b"//" + pub.netloc.encode(), body)
        return body

    def local(url, base):
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin("https://%s%s" % (cms, base), url.strip()))
        except ValueError:
            return None
        if u.scheme not in ("http", "https") or u.netloc.lower() not in own:
            return None
        path = urllib.parse.quote(urllib.parse.unquote(u.path or "/"), safe="/~!$&'()*+,;=:@")
        if SKIP_PATH.search(path):
            return None
        if u.query and not re.search(r"\.[a-z0-9]{2,5}$", path, re.I):
            dynamic[path + "?" + u.query] += 1
            return None
        return path

    dynamic, forms, errors, redirects = Counter(), set(), [], []
    queue, seen, saved = deque(["/"] + a.path + ["/wp-sitemap.xml", "/sitemap.xml", "/robots.txt", "/favicon.ico"]), set(), {}
    optional = {"/wp-sitemap.xml", "/sitemap.xml", "/robots.txt", "/favicon.ico"}
    ago = 0
    # 404ページは先に取り、そのページだけが使うファイルも書き出しの対象に入れる
    status, hd, body = fetch("/cleanmig-404-" + hashlib.sha1(cms.encode()).hexdigest()[:12] + "/")
    if status == 404 and "html" in (hd.get("Content-Type") or ""):
        body, ago = fix_ago(STRIP_HEAD.sub(b"", body))
        assets = parse_html(body).links + asset_urls(body, own)
        queue.extend(x for x in (local(f, "/") for f in assets) if x and re.search(ASSET_EXT + "$", x, re.I))
        (out / "404.html").write_bytes(rewrite(body))
    while queue:
        path = queue.popleft()
        if path in seen:
            continue
        seen.add(path)
        if len(seen) > a.max_pages:
            raise SystemExit("取得数が上限 %d を超えました。--max-pages で増やせます" % a.max_pages)
        status, hd, body = fetch(path)
        ctype = (hd.get("Content-Type") or "").split(";")[0].lower()
        if status in (301, 302, 307, 308):
            to = local(hd.get("Location", ""), path)
            if to and to != path:
                redirects.append((path, to))
                queue.append(to)
            elif not to and path not in optional:
                errors.append("%s は外部または管理画面へ転送される" % path)
            continue
        if status != 200:
            if path not in optional:
                errors.append("%s が %d を返した" % (path, status))
            continue
        is_html = ctype in ("text/html", "application/xhtml+xml")
        name = save_name(path, is_html)
        if name is None or name in saved:
            errors.append("%s を保存できない(名前の衝突または不正)" % path)
            continue
        found = []
        if is_html:
            body, n = fix_ago(STRIP_HEAD.sub(b"", body))
            ago += n
            p = parse_html(body)
            found = p.links
            forms.update("%s %s" % (path, act or "(同じページ)") for m, act in p.forms if m == "post")
            found += asset_urls(body, own)
            found += css_urls(" ".join(re.findall(r"<style[^>]*>(.*?)</style>", body.decode("utf-8", "replace"), re.S | re.I)))
        elif ctype == "text/css":
            found = css_urls(body.decode("utf-8", "replace"))
        elif ctype.endswith("javascript"):
            found = [x for x in re.findall(r"""(?:\bfrom|\bimport)\s*\(?\s*["'](\.{1,2}/[^"'\s]+\.m?js[^"']*)["']""", body.decode("utf-8", "replace"))]
        elif ctype.endswith("xml"):
            body = re.sub(rb"<\?xml-stylesheet[^>]*\?>\s*", b"", body)
            found = [html.unescape(x) for x in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", body.decode("utf-8", "replace"))]
        queue.extend(x for x in (local(f, path) for f in found) if x and x not in seen)
        if is_html or ctype.startswith("text/") or ctype.endswith(("xml", "json", "javascript")):
            body = rewrite(body)
        dest = out / name
        if out not in dest.resolve().parents:
            errors.append("%s は書き出し先の外になるため保存しない" % path)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        saved[name] = path
    rules = sorted({"%s %s 301" % (f, t) for f, t in redirects if " " not in f + t and f.rstrip("/") != t.rstrip("/")})
    if rules:
        (out / "_redirects").write_text("\n".join(rules) + "\n", "utf-8")
    print("書き出し: %d ファイル、転送 %d 件 → %s" % (len(saved), len(rules), out))
    if ago:
        print("「○分前」のような表示を日付に置き換え: %d か所" % ago)
    for title, items in (("静的配信では動かない送信フォーム(別の受け口が必要)", sorted(forms)),
                         ("静的化できない検索・絞り込みのURL", sorted(dynamic)), ("取得できなかったもの", errors)):
        if items:
            print("\n%s: %d件" % (title, len(items)))
            for x in items[:20]:
                print("  - " + clean(x))
    return 1 if errors else 0


# ---------------------------------------------------------------- gate / deploy

def gate(dist, target="cloudflare", allow_hosts=(), forbid=(), own=()):
    root = Path(dist).resolve()
    rep = Report("公開前 検査レポート", root)
    n, missing = 0, {}
    own = {h.lower() for h in own}
    for rel, p in walk(root, rep):
        n += 1
        parts, size = rel.split("/"), p.stat().st_size
        if any(x.startswith(".") for x in parts) and parts[0] != ".well-known":
            rep.add("HIGH", "隠しファイル", rel, "公開してはいけない隠しファイル")
        if SERVER_EXT.search(rel) or PHP_EXT.search(parts[-1]):
            rep.add("HIGH", "プログラム", rel, "サーバー側プログラムは公開しない")
        if SENSITIVE_NAME.search(parts[-1]):
            rep.add("HIGH", "機密の可能性", rel, "バックアップ・ログ・鍵などの可能性")
        if target == "cloudflare" and size > 25 * 1024 * 1024:
            rep.add("HIGH", "容量", rel, "Workers静的アセットの上限25MiBを超える(R2などへ分ける)")
        data = read_file(p, rel, rep)
        if data is None:
            continue
        if PHP_TAG.search(data) and not rel.endswith((".txt", ".md")):
            rep.add("HIGH", "プログラム", rel, "PHPコードが含まれている")
        for rx, msg in SECRETS:
            if rx.search(data):
                rep.add("HIGH", "機密情報", rel, msg + "が含まれている")
        check_js(rel, data, rep)
        if rel.lower().endswith((".html", ".htm", ".js", ".css", ".xml", ".json", ".txt", "_redirects")):
            for f in forbid:
                if f.encode() in data:
                    rep.add("HIGH", "管理側ホスト名", rel, "公開物に管理側のホスト名が残っている", f)
            if re.search(rb"https?:(?:\\?/){2}(?:localhost|127\.0\.0\.1)", data) and not rel.lower().endswith(".js"):
                rep.add("HIGH", "管理側ホスト名", rel, "公開物に localhost へのURLが残っている")
            if "【要記入】".encode() in data:
                rep.add("HIGH", "未記入", rel, "【要記入】が残っている")
        if rel.lower().endswith((".html", ".htm")):
            scripts, frames = external_hosts(data)
            for kind, hs in (("スクリプト", scripts), ("埋め込み", frames)):
                for h in sorted(set(hs) - set(allow_hosts) - own):
                    rep.add("HIGH", "未承認の外部" + kind, rel, "確認済みなら --allow-host %s で許可する" % h, h)
            page = parse_html(data)
            for kind, urls in (("送信先", [act for _, act in page.forms]), ("自動転送", page.jumps)):
                for h in sorted({h for h in map(host_of, urls) if h} - set(allow_hosts) - own):
                    rep.add("HIGH", "未承認の外部" + kind, rel, "確認済みなら --allow-host %s で許可する" % h, h)
            for u in set(page.links + asset_urls(data, own)):
                try:
                    s = urllib.parse.urlsplit(urllib.parse.urljoin("https://site.invalid/" + urllib.parse.quote(rel), u))
                except ValueError:
                    continue
                if s.netloc.lower() in own | {"site.invalid"} and re.search(ASSET_EXT + "$", s.path, re.I):
                    f = urllib.parse.unquote(s.path).lstrip("/")
                    if not os.path.isfile(root / f):
                        missing.setdefault(f, []).append(rel)
    for f, w in sorted(missing.items()):
        rep.add("HIGH" if f.endswith((".js", ".css", ".mjs")) else "MEDIUM", "参照切れ", f, "%d ページが参照するファイルがない" % len(w), ", ".join(w[:3]))
    if not (root / "index.html").is_file():
        rep.add("HIGH", "構成", "index.html", "トップページがない")
    if not (root / "404.html").is_file():
        rep.add("INFO", "構成", "404.html", "404ページがない")
    if target == "cloudflare" and n > 20000:
        rep.add("INFO", "容量", "全体", "%d ファイル。Workers無料プランの上限20,000を超える(有料は100,000)" % n)
    if target == "aws" and (root / "_redirects").is_file():
        rep.add("MEDIUM", "構成", "_redirects", "AWSでは効かない。CloudFront側で転送を設定する")
    rep.fact("ファイル", "%d個" % n)
    return rep


HEADERS = """/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Strict-Transport-Security: max-age=86400
"""


def run(cmd, cwd=None, capture=False):
    print("$ " + " ".join(cmd))
    env = {**os.environ, "DO_NOT_TRACK": "1"}  # 外部CLIの利用状況送信を止める
    r = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE if capture else None, text=True)
    if r.returncode:
        raise SystemExit("失敗しました(終了コード %d): %s" % (r.returncode, cmd[0]))
    return (r.stdout or "").strip()


def cmd_gate(a):
    root = Path(a.dist).resolve()
    if not root.is_dir():
        raise SystemExit("フォルダがありません: %s" % root)
    return finish(gate(root, a.target, a.allow_host, a.forbid, a.own_host), safe_out(a.out, root))


def need_login():
    """Cloudflareに入っていなければ、時間のかかる作業の前に止める。"""
    r = subprocess.run(["npx", "--yes", CF_CLI, "auth", "whoami"], capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "DO_NOT_TRACK": "1"})
    if re.search(r'"authenticated"\s*:\s*false', r.stdout):
        raise SystemExit("Cloudflareにログインしていません。先に次を実行し、使うアカウントかを確かめてください:\n  npx %s auth login\n  npx %s auth whoami" % (CF_CLI, CF_CLI))


def confirm_live(host, index, tries=12, wait=5):
    """公開した住所を開き、いま出したものと同じかを見る。住所の打ち間違いに気づくため。"""
    want = index.read_bytes()
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request("https://%s/" % host, headers={"User-Agent": UA, "Cache-Control": "no-cache"}), timeout=15) as r:
                if r.read(len(want) + 1) == want:
                    return True
        except (urllib.error.URLError, OSError, ValueError):
            pass
        if i + 1 < tries:
            time.sleep(wait)
    return False


def cmd_deploy(a):
    root = Path(a.dist).resolve()
    if not root.is_dir():
        raise SystemExit("フォルダがありません: %s" % root)
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,50}[a-z0-9]", a.name):
        raise SystemExit("--name は英小文字・数字・ハイフンで指定してください")
    for d in a.domain:
        if not HOSTNAME.match(d):
            raise SystemExit("ドメインの形が正しくありません: %s" % d)
    if a.target == "cloudflare" and bool(a.domain) == a.workers_dev:
        raise SystemExit("--domain か --workers-dev のどちらか一方を指定してください")
    if a.account_id and not re.fullmatch(r"[0-9a-f]{32}", a.account_id):
        raise SystemExit("--account-id は32桁の英数字です")
    if a.target == "aws" and (len(a.domain) != 1 or not re.fullmatch(r"arn:aws:acm:us-east-1:\d{12}:certificate/[\w-]+", a.cert_arn or "")):
        raise SystemExit("AWSでは --domain を1つと、us-east-1 の --cert-arn が必要です")
    work = safe_out(a.work, root)
    if root in [work, *work.parents] or work in root.parents:
        raise SystemExit("--work は公開フォルダと重ならない場所にしてください")
    rep = gate(root, a.target, a.allow_host, a.forbid, a.domain + a.own_host)
    finish(rep, work / "gate")
    if rep.counts()["HIGH"]:
        print("HIGH が残っているため、公開しません。")
        return 1
    if a.target == "cloudflare" and a.apply:
        need_login()
    release = work / ("release-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
    site = release / "site"
    shutil.copytree(root, site)
    if a.target == "cloudflare" and not (site / "_headers").exists():
        # 仮公開(workers.dev)は検索に載せない
        (site / "_headers").write_text(HEADERS + ("  X-Robots-Tag: noindex\n" if a.workers_dev else ""), "utf-8")
    where = ", ".join(a.domain) or "workers.dev"
    if a.apply and a.account_id:
        print("公開先アカウント: " + a.account_id)
    if a.apply and not a.yes:
        if input("%s の %s へ公開します。続けるには %s と入力: " % (a.target, where, a.name)).strip() != a.name:
            print("中止しました。")
            return 1

    if a.target == "cloudflare":
        cfg = {"name": a.name, "compatibilityDate": (dt.date.today() - dt.timedelta(days=7)).isoformat(),
               "workersDev": a.workers_dev, "previewUrls": False,
               "assets": {"htmlHandling": "auto-trailing-slash", "notFoundHandling": "404-page"}}
        if a.domain:
            cfg["domains"] = a.domain
        (release / "package.json").write_text(json.dumps({"name": a.name, "private": True, "type": "module"}) + "\n", "utf-8")
        (release / "cloudflare.config.ts").write_text(
            'import { defineConfig } from "cf/config";\n\nexport default defineConfig({ %sworker: %s });\n' % ('accountId: "%s", ' % a.account_id if a.account_id else "", json.dumps(cfg, ensure_ascii=False, indent=2)), "utf-8")
        if not a.account_id:
            print("注意: --account-id の指定がありません。複数のアカウントに入れる方は、公開先を固定してください。")
        run(["npm", "install", "--no-audit", "--no-fund", "--save-dev", "--save-exact", CF_CLI], cwd=release)
        run(["npx", "--no-install", "cf", "deploy", "./site"] + ([] if a.apply else ["--dry-run"]), cwd=release)
    else:
        tpl = Path(a.template or Path(__file__).resolve().parent.parent / "infra/aws/site.yaml")
        params = ["DomainName=" + a.domain[0], "CertificateArn=" + a.cert_arn] + (["WebAclArn=" + a.web_acl_arn] if a.web_acl_arn else [])
        aws = ["aws"] + (["--profile", a.aws_profile] if a.aws_profile else []) + ["--region", "us-east-1"]
        up = aws + ["cloudformation", "deploy", "--stack-name", a.name, "--template-file", str(tpl), "--no-fail-on-empty-changeset", "--parameter-overrides"] + params
        sync = lambda b: aws + ["s3", "sync", str(site), "s3://%s" % b, "--delete", "--exclude", "_headers", "--exclude", "_redirects"]
        inv = lambda i: aws + ["cloudfront", "create-invalidation", "--distribution-id", i, "--paths", "/*"]
        if not a.apply:
            print("予行(AWSには接続していません)。--apply で次を実行します:")
            for c in (up, sync("<BucketName>"), inv("<DistributionId>")):
                print("  " + " ".join(c))
        else:
            run(up)
            raw = run(aws + ["cloudformation", "describe-stacks", "--stack-name", a.name, "--query", "Stacks[0].Outputs", "--output", "json"], capture=True)
            o = {x["OutputKey"]: x["OutputValue"] for x in json.loads(raw)}
            run(sync(o["BucketName"]))
            run(inv(o["DistributionId"]))
            print("DNSの向き先: %s" % o["DistributionDomain"])
    print(("公開しました: " if a.apply else "予行が終わりました: ") + where)
    for h in [h for h in a.own_host if a.apply and a.workers_dev and h.endswith(".workers.dev")]:
        print("開けるかを確かめています(1分ほど): https://%s/" % h)
        if confirm_live(h, site / "index.html"):
            print("いま公開したものと同じ内容が見えています")
        else:
            print("確かめられませんでした。上のCloudflareの表示にあるURLと、https://%s/ が同じかを見てください。違うなら、サブドメインの指定が間違っています" % h)
    print("この版の控え: %s" % release)
    return 0


# ---------------------------------------------------------------- preview

HIDE_PARTS = """<?php
// 入れ直していないプラグインの部品([contact-form-7 id="1"] など)が、文字のまま出ないようにする
add_filter('the_content', function ($c) {
    return preg_replace_callback('/\\[([a-z][\\w-]+)(?:\\s+[\\w-]+=[^\\]]*)\\](?:\\s*\\[\\/\\1\\])?/i', function ($m) { return shortcode_exists($m[1]) ? $m[0] : ''; }, $c);
}, 9);
// 静的サイトでは動かない検索欄を出さない
add_filter('get_search_form', '__return_empty_string');
add_filter('render_block_core/search', '__return_empty_string');
"""
IMPORT_HOOK = 'WP_CLI::add_wp_hook("http_request_host_is_external", "__return_true");'  # 手元のコンテナから画像を受け取るため


def cmd_preview(a):
    """手元のコピーから、暫定の公開まで。carry → DockerのWordPress → export → gate → deploy を続けて行う。"""
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,40}[a-z0-9]", a.name):
        raise SystemExit("--name は英小文字・数字・ハイフンで指定してください")
    if not a.subdomain:
        print("Cloudflareの画面の「Workers & Pages」に出ている「Your subdomain」を入れてください。")
        a.subdomain = input("〇〇.workers.dev の 〇〇: ")
    a.subdomain = a.subdomain.strip().lower().removeprefix("https://").strip("/").removesuffix(".workers.dev")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", a.subdomain):
        raise SystemExit("--subdomain は workers.dev の前に付く名前だけを指定してください 例 my-account")
    compose = Path(__file__).resolve().parent.parent / "cms/local.yaml"
    if not compose.is_file():
        raise SystemExit("cms/local.yaml がありません。リポジトリごと取得してください")
    if not shutil.which("docker"):
        raise SystemExit("docker がありません。Docker Desktop などを入れて起動してください")
    out = safe_out(a.out, Path(a.root).resolve())
    project, local = "cleanmig-" + a.name, "http://localhost:%d" % a.port
    have = subprocess.run(["docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project], capture_output=True, text=True)
    if have.returncode:
        raise SystemExit("docker に接続できません。起動しているか確かめてください: %s" % have.stderr.strip())
    if have.stdout.strip():
        raise SystemExit("同じ名前のWordPressが手元に残っています。作り直すなら、先に消してください(中の記事も消えます):\n  docker compose -p %s down -v" % project)

    if a.apply:
        need_login()
    print("== 1/5 持っていくものを選ぶ")
    main(["carry", a.root, "--sql", a.sql, "--media-url", "http://wordpress/carry-in", "--out", str(out / "carry")]
         + (["--prefix", a.prefix] if a.prefix else []) + (["--offline"] if a.offline else []))
    site = json.loads((out / "carry/site.json").read_text("utf-8"))

    def private(name, text):
        with os.fdopen(os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            fh.write(text)
        return out / name
    secret = os.urandom(16).hex()
    env = private("local.env", "DB_PASSWORD=%s\nPORT=%d\n" % (os.urandom(16).hex(), a.port))
    dc = ["docker", "compose", "-p", project, "--env-file", str(env), "-f", str(compose)]

    def do(args, must=True, **kw):
        r = subprocess.run(dc + args, capture_output=True, text=True, **({} if "input" in kw else {"stdin": subprocess.DEVNULL}), **kw)
        if r.returncode and must:
            raise SystemExit("失敗しました: %s\n%s" % (" ".join(args[:7]), (r.stderr or r.stdout)[-1500:]))
        return r

    def wp(*args, **kw):
        return do(["run", "--rm", "-T", "cli", "wp", *args], **kw)

    print("== 2/5 手元のDockerにWordPressを新しく作る(初回は数分かかる)")
    do(["up", "-d", "--wait", "db", "wordpress"])
    for _ in range(60):
        if do(["exec", "-T", "wordpress", "sh", "-c", "test -f wp-config.php && test -f wp-settings.php"], must=False).returncode == 0:
            break
        time.sleep(1)
    wp("core", "install", "--url=" + local, "--title=" + (site["blogname"] or a.name), "--admin_user=editor", "--admin_email=editor@example.com",
       "--skip-email", "--prompt=admin_password", input=secret + "\n")
    login = private("local-login.txt", "%s/wp-admin/\nユーザー名: editor\nパスワード: %s\n" % (local, secret))
    notes = ["プラグインの部品(フォームなど)が入ったページは、その部分を隠した"] if "## プラグインの部品" in (out / "carry/carry.md").read_text("utf-8") else []
    if wp("language", "core", "install", "ja", "--activate", must=False).returncode:
        notes.append("日本語の言語ファイルを入れられなかった")
    old = wp("post", "list", "--post_type=post,page", "--post_status=any", "--format=ids").stdout.split()
    if old:
        wp("post", "delete", *old, "--force")
    if not (SLUG.match(site["theme"]) and wp("theme", "install", site["theme"], "--activate", must=False).returncode == 0):
        notes.append("テーマ「%s」は公式から入れられないので、標準のテーマで出す" % clean(site["theme"], 60))
    wp("language", "theme", "install", "--all", "ja", must=False)
    wp("rewrite", "structure", site["permalink_structure"])
    for k in ("blogdescription", "timezone_string", "gmt_offset", "date_format", "time_format", "posts_per_page"):
        if site[k]:
            wp("option", "update", k, site[k], must=False)

    print("== 3/5 記事と画像を入れる")
    wp("plugin", "install", "wordpress-importer", "--activate")
    do(["cp", str(out / "carry/wordpress.xml"), "wordpress:/var/www/html/carry-in.xml"])
    if (out / "carry/uploads").is_dir():
        do(["cp", str(out / "carry/uploads"), "wordpress:/var/www/html/carry-in"])
    do(["exec", "-T", "wordpress", "sh", "-c", "chown -R www-data:www-data carry-in carry-in.xml; true"])
    r = wp("import", "carry-in.xml", "--authors=create", "--exec=" + IMPORT_HOOK, must=False)
    (out / "import.log").write_text(r.stdout + r.stderr, "utf-8")
    # 元と同じ場所に、同じ名前で置く。本文の画像のURLを書き換えなくて済む
    do(["exec", "-T", "wordpress", "sh", "-c", "[ ! -d carry-in ] || cp -a carry-in/. wp-content/uploads/; rm -rf carry-in carry-in.xml; mkdir -p wp-content/mu-plugins; cat > wp-content/mu-plugins/hide-parts.php"], input=HIDE_PARTS)
    do(["cp", str(compose.parent / "away.php"), "wordpress:/var/www/html/wp-content/mu-plugins/away.php"])
    do(["exec", "-T", "wordpress", "sh", "-c", "chown -R root:root wp-content/mu-plugins; chmod 755 wp-content/mu-plugins; chmod 644 wp-content/mu-plugins/*"])
    failed = re.findall(r"Failed to import[^\n]*", r.stdout + r.stderr)
    if r.returncode or failed:
        notes.append("取り込めなかったものがある(%d件)。import.log を見る" % max(1, len(failed)))
    wp("plugin", "uninstall", "wordpress-importer", "--deactivate")
    for h in site["hosts"]:
        for sc in ("https", "http"):
            wp("search-replace", "%s://%s" % (sc, h), local, "--skip-columns=guid", must=False)
    is_page = lambda i: i and wp("post", "get", str(i), "--field=post_type", must=False).stdout.strip() == "page"
    if is_page(site["front_page"]):
        wp("option", "update", "page_on_front", str(site["front_page"]))
        wp("option", "update", "show_on_front", "page")
    if is_page(site["posts_page"]):
        wp("option", "update", "page_for_posts", str(site["posts_page"]))
    for loc, slug in site["menus"].items():
        wp("menu", "location", "assign", slug, loc, must=False)
    # 静的サイトでは動かないので、コメントの受け付けを止める
    ids = wp("post", "list", "--post_type=post,page", "--post_status=any", "--comment_status=open", "--format=ids", must=False).stdout.split()
    for i in range(0, len(ids), 200):
        wp("post", "update", *ids[i:i + 200], "--comment_status=closed", must=False)
    wp("option", "update", "default_comment_status", "closed")
    wp("rewrite", "flush")

    print("== 4/5 静的ファイルにして検査する")
    host, dist = "%s.%s.workers.dev" % (a.name, a.subdomain), out / "dist"
    main(["export", "--origin", local, "--public", "https://" + host, "--out", str(dist)])
    allow, forbid = sorted(EMBED_JS) + site["embeds"], "localhost:%d" % a.port
    rep = gate(dist, allow_hosts=allow, forbid=[forbid], own=[host])
    finish(rep, out / "gate")

    print("== 5/5 暫定の公開")
    go = ["deploy", str(dist), "--name", a.name, "--workers-dev", "--own-host", host, "--forbid", forbid, "--work", str(out / "release")]
    for h in allow:
        go += ["--allow-host", h]
    if a.account_id:
        go += ["--account-id", a.account_id]
    code = 0
    if rep.counts()["HIGH"]:
        code = 1
        print("HIGHが残っているため、公開しません。%s を見てください" % (out / "gate/report.md"))
    elif a.apply:
        code = main(go + ["--apply"])
        if code == 0:
            print("暫定のURL: https://%s/ (知っていれば誰でも開ける。検索エンジンには載せない設定)" % host)
    else:
        print("外には、まだ何も出していません。手元の表示を見て、よければ次を実行してください:\n  python3 %s %s --apply" % (shlex.quote(sys.argv[0]), shlex.join(go)))
    print("\n手元のWordPress: %s/ (ログインの情報は %s)" % (local, login))
    for x in notes + ["自動で外したものの内訳は %s" % (out / "carry/carry.md")]:
        print("- " + x)
    return code


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cleanmig", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="移転元のファイルとDBを診断(読み取り専用)")
    s.add_argument("root", nargs="?")
    s.add_argument("--sql", help="DBダンプ(.sql / .sql.gz)")
    s.add_argument("--out", required=True)
    s.add_argument("--static", action="store_true", help="WordPressを探さず静的サイトとして扱う")
    s.add_argument("--review-theme", action="append", default=[], metavar="NAME", help="公式と照合できるテーマでも検査票を出す")
    s.add_argument("--clamav", action="store_true", help="手元のClamAV(clamscan)も使う")
    s.add_argument("--offline", action="store_true", help="公式チェックサムを取りに行かない")
    s.add_argument("--checksum-cache", help="取得したチェックサムの保存先")
    s.set_defaults(fn=cmd_scan)
    g = sub.add_parser("logs", help="アクセスログから侵入の跡を探す(読み取り専用、通信なし)")
    g.add_argument("paths", nargs="+", help="アクセスログのファイルかフォルダ(.gz も可)")
    g.add_argument("--scan", metavar="REPORT_JSON", help="scan の report.json。見つかったファイルが開かれていたかを調べる")
    g.add_argument("--known-ip", action="append", default=[], metavar="IP", help="自分たちのIPか範囲。それ以外の管理画面の利用を要確認にする")
    g.add_argument("--login-path", action="append", default=[], metavar="PATH", help="変更したログイン画面のパス 例 /my-login")
    g.add_argument("--out", required=True)
    g.set_defaults(fn=cmd_logs)
    m = sub.add_parser("summary", help="scan と logs の結果を1枚にまとめる")
    m.add_argument("--case", help="scan/fetch.sh で作ったフォルダ")
    m.add_argument("--scan", metavar="REPORT_JSON")
    m.add_argument("--logs", metavar="REPORT_JSON")
    m.add_argument("--out", required=True)
    m.set_defaults(fn=cmd_summary)
    k = sub.add_parser("check", help="scan から share までを続けて行う")
    k.add_argument("root", help="手元に取った公開フォルダのコピー")
    k.add_argument("--sql", help="DBダンプ(.sql / .sql.gz)")
    k.add_argument("--logs", action="append", default=[], metavar="PATH", help="アクセスログのファイルかフォルダ")
    k.add_argument("--offline", action="store_true", help="公式チェックサムを取りに行かない")
    k.add_argument("--out", required=True)
    k.set_defaults(fn=cmd_check)
    h = sub.add_parser("share", help="見てもらうために、名前や連絡先を伏せた結果を作る(送信はしない)")
    h.add_argument("report", nargs="+", metavar="REPORT_JSON", help="scan / logs の report.json")
    h.add_argument("--no-evidence", action="store_true", help="抜き書きを全部外す")
    h.add_argument("--out", required=True)
    h.set_defaults(fn=cmd_share)
    for x in (k, h):
        x.add_argument("--own-host", action="append", default=[], help="伏せるサイト名 例 example.com(DBがあれば自動で分かる)")
        x.add_argument("--hide", action="append", default=[], metavar="WORD", help="ほかに伏せたい言葉(会社名など)")
    y = sub.add_parser("carry", help="新しいWordPressへ持っていける記事と画像だけを、自動で取り出す")
    y.add_argument("root", help="手元に取った公開フォルダのコピー")
    y.add_argument("--sql", required=True, help="DBダンプ(.sql / .sql.gz)")
    y.add_argument("--media-url", metavar="URL", help="旧サイトがもう見えないとき、取り出した uploads を置いた場所。画像の登録に使う 例 https://new.example.net/carry-in")
    y.add_argument("--prefix", help="DBの表の接頭辞(wp-config.php がないとき) 例 wp_")
    y.add_argument("--offline", action="store_true", help="プラグインの配布状況を公式に問い合わせない")
    y.add_argument("--out", required=True)
    y.set_defaults(fn=cmd_carry)
    v = sub.add_parser("preview", help="手元のコピーから暫定の公開まで(carry、DockerのWordPress、export、gate、deploy を続けて行う)")
    v.add_argument("root", help="手元に取った公開フォルダのコピー")
    v.add_argument("--sql", required=True, help="DBダンプ(.sql / .sql.gz)")
    v.add_argument("--name", required=True, help="暫定の名前。https://<名前>.<サブドメイン>.workers.dev になる")
    v.add_argument("--subdomain", help="Cloudflareの workers.dev の前に付く名前。省くと、途中で聞く")
    v.add_argument("--account-id", help="CloudflareのアカウントID。公開先を固定する")
    v.add_argument("--port", type=int, default=8080, help="手元のWordPressの番号")
    v.add_argument("--prefix", help="DBの表の接頭辞(wp-config.php がないとき) 例 wp_")
    v.add_argument("--offline", action="store_true", help="プラグインの配布状況を公式に問い合わせない")
    v.add_argument("--apply", action="store_true", help="検査が通ったら公開する(名前の入力で確かめる)")
    v.add_argument("--out", required=True)
    v.set_defaults(fn=cmd_preview)
    e = sub.add_parser("export", help="再構築したWordPressを静的ファイルへ書き出す")
    e.add_argument("--origin", required=True, help="手元のWordPress 例 http://127.0.0.1:8080")
    e.add_argument("--host", help="WordPressに設定した管理側ホスト名 例 cms.example.com")
    e.add_argument("--public", required=True, help="公開URL 例 https://www.example.com")
    e.add_argument("--out", required=True)
    e.add_argument("--path", action="append", default=[], help="リンクされていないページを追加")
    e.add_argument("--max-pages", type=int, default=20000)
    e.set_defaults(fn=cmd_export)
    n = sub.add_parser("dns", help="DNSを切り替える前の確認(読み取り専用)")
    n.add_argument("domain", help="ドメイン本体 例 example.com")
    n.add_argument("--zone-file", metavar="FILE", help="Cloudflareの「インポートとエクスポート」で書き出したファイル。写し漏れを調べる")
    n.add_argument("--selector", action="append", default=[], help="DKIMのセレクタ名(メール会社の設定画面にある)")
    n.add_argument("--name", action="append", default=[], help="ほかに調べるサブドメイン 例 --name shop --name a.b")
    n.add_argument("--ct", action="store_true", help="証明書の公開記録(crt.sh)から、使われていた名前も探す")
    n.add_argument("--out", required=True)
    n.set_defaults(fn=cmd_dns)
    t = sub.add_parser("cert", help="今の証明書を調べる(読み取り専用)")
    t.add_argument("host", nargs="+", help="www.example.com や mail.example.com:993")
    t.add_argument("--ip", help="DNSではなく、このIPへつなぐ。切り替える前の新しいサーバーを調べるとき")
    t.add_argument("--out", required=True)
    t.set_defaults(fn=cmd_cert)
    for name, fn, hlp in (("gate", cmd_gate, "公開フォルダを検査"), ("deploy", cmd_deploy, "検査に通ったものを公開(既定は予行)")):
        d = sub.add_parser(name, help=hlp)
        d.add_argument("dist")
        d.add_argument("--target", choices=("cloudflare", "aws"), default="cloudflare")
        d.add_argument("--allow-host", action="append", default=[], help="確認済みの外部スクリプト・埋め込みのホスト")
        d.add_argument("--forbid", action="append", default=[], help="公開物に残ってはいけない文字列(管理側ホスト名など)")
        d.add_argument("--own-host", action="append", default=[], help="このサイト自身のホスト名 例 www.example.com")
        d.set_defaults(fn=fn)
        if name == "gate":
            d.add_argument("--out", required=True)
        else:
            d.add_argument("--name", required=True, help="Worker名 / CloudFormationスタック名")
            d.add_argument("--domain", action="append", default=[])
            d.add_argument("--workers-dev", action="store_true", help="独自ドメインでなく workers.dev に出す(誰でも見られる)")
            d.add_argument("--work", required=True, help="版の控えを残す作業フォルダ")
            d.add_argument("--apply", action="store_true", help="実際に公開する")
            d.add_argument("--yes", action="store_true", help="公開時の確認入力を省く")
            d.add_argument("--account-id", help="CloudflareのアカウントID。公開先を固定する")
            d.add_argument("--cert-arn")
            d.add_argument("--web-acl-arn")
            d.add_argument("--aws-profile")
            d.add_argument("--template")
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
