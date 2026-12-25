<?php
/**
 * Tailscaleを通して、自分の別の端末から管理画面を開くための部品。wp-content/mu-plugins/ に置く。
 * local.env に、開くときに使う名前とIPを書いたときだけ働く。 例: AWAY_HOST=my-mac,100.101.102.103
 * WordPressに記録する住所は http://localhost:8080 のまま変えず、画面に出すときだけ読み替える。
 * こうしておくと、どの端末で書いても、静的化したときに中の住所が公開側へ漏れない。
 */
(function () {
    $hosts = array_filter(array_map('trim', explode(',', strtolower((string) getenv('AWAY_HOST')))), function ($h) {
        return preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/', $h);
    });
    if (!$hosts || !defined('WP_HOME')) {
        return;
    }
    $home = rtrim(WP_HOME, '/');
    $swap = function ($text, $from, $to) {
        foreach (array('strval', function ($s) { return str_replace('/', '\\/', $s); }, 'rawurlencode') as $form) {
            $text = preg_replace('/' . preg_quote($form($from), '/') . '(?![\w.-])/i', addcslashes($form($to), '\\$'), $text) ?? $text;
        }
        return $text;
    };
    $port = parse_url($home, PHP_URL_PORT);
    // どの端末で保存しても、記録する住所は手元のものに揃える
    add_filter('wp_insert_post_data', function ($d) use ($swap, $hosts, $port, $home) {
        foreach (array('post_content', 'post_excerpt', 'guid') as $k) {
            foreach (isset($d[$k]) ? $hosts : array() as $h) {
                $d[$k] = $swap($d[$k], "http://$h" . ($port ? ":$port" : ''), $home);
            }
        }
        return $d;
    }, 99);
    $now = strtolower($_SERVER['HTTP_HOST'] ?? '');
    if (!in_array(preg_replace('/:\d+$/', '', $now), $hosts, true)) {
        return;
    }
    $url = 'http://' . $now;
    add_filter('redirect_canonical', '__return_false');
    add_filter('allowed_redirect_hosts', function ($h) use ($hosts) { return array_merge($h, $hosts); });
    add_filter('wp_redirect', function ($to) use ($swap, $home, $url) { return $swap($to, $home, $url); }, 99);
    ob_start(function ($body) use ($swap, $home, $url) {
        foreach (headers_list() as $h) {
            if (stripos($h, 'content-type:') === 0 && !preg_match('#text/|json|javascript|xml#i', $h)) {
                return $body;
            }
        }
        return $swap($body, $home, $url);
    });
})();
