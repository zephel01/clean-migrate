# 公開側のWAFと、管理側(CMS)のTunnel + Access。
# 公開サイト本体(Worker)は tool/cleanmig.py deploy が作る。

terraform {
  required_version = ">= 1.9"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# 認証は環境変数 CLOUDFLARE_API_TOKEN

# ドメイン名を取り、ホスト名が1段かどうかを確かめるために使う
data "cloudflare_zone" "this" {
  zone_id = var.zone_id
}

locals {
  public_hosts = join(" ", [for h in var.public_hostnames : "\"${h}\""])
  protected = merge(
    { cms = { host = var.cms_hostname, emails = var.cms_emails } },
    var.preview_hostname == null ? {} : { preview = { host = var.preview_hostname, emails = var.preview_emails } }
  )
}

# ---- Access: 管理画面と確認用サイトは、許可したメールアドレスだけが開ける ----

resource "cloudflare_zero_trust_access_policy" "allow" {
  for_each   = local.protected
  account_id = var.account_id
  name       = "clean-migrate ${each.value.host}"
  decision   = "allow"
  include    = [for e in each.value.emails : { email = { email = e } }]
  # IdPが認証方式(amr)を渡す場合だけ指定する。渡さないIdPで指定すると誰も入れない
  require          = each.key == "cms" && var.cms_auth_method != null ? [{ auth_method = { auth_method = var.cms_auth_method } }] : []
  session_duration = "8h"

  # 二重のサブドメイン(a.b.example.com)は無料の証明書では開けず、Accessの画面も出ない。作る前に止める
  lifecycle {
    precondition {
      condition = (
        endswith(each.value.host, ".${data.cloudflare_zone.this.name}") &&
        !strcontains(trimsuffix(each.value.host, ".${data.cloudflare_zone.this.name}"), ".")
      )
      error_message = "Accessで守るホスト名は ${data.cloudflare_zone.this.name} の1段下にしてください(例 cms.${data.cloudflare_zone.this.name})。指定された名前: ${each.value.host}"
    }
  }
}

resource "cloudflare_zero_trust_access_application" "app" {
  for_each                   = local.protected
  account_id                 = var.account_id
  name                       = "clean-migrate ${each.value.host}"
  type                       = "self_hosted"
  domain                     = each.value.host
  session_duration           = "8h"
  allowed_idps               = var.allowed_idps
  auto_redirect_to_identity  = length(var.allowed_idps) == 1
  http_only_cookie_attribute = true
  same_site_cookie_attribute = "lax"
  app_launcher_visible       = false
  policies                   = [{ id = cloudflare_zero_trust_access_policy.allow[each.key].id, precedence = 1 }]
}

# ---- Tunnel: 管理側サーバーは外向き接続だけ。公開ポートを開けない ----

resource "cloudflare_zero_trust_tunnel_cloudflared" "cms" {
  account_id = var.account_id
  name       = "clean-migrate-${replace(var.cms_hostname, ".", "-")}"
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "cms" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.cms.id
  config = {
    ingress = [
      {
        hostname = var.cms_hostname
        service  = "http://wordpress:80"
        # Accessの署名をcloudflared側でも検証する。Accessの設定を誤って消しても素通しにならない
        origin_request = {
          access = {
            required  = true
            team_name = var.team_name
            aud_tag   = [cloudflare_zero_trust_access_application.app["cms"].aud]
          }
        }
      },
      { service = "http_status:404" }
    ]
  }
}

# Accessができてから名前を公開する
resource "cloudflare_dns_record" "cms" {
  zone_id    = var.zone_id
  name       = var.cms_hostname
  type       = "CNAME"
  content    = "${cloudflare_zero_trust_tunnel_cloudflared.cms.id}.cfargotunnel.com"
  proxied    = true
  ttl        = 1
  depends_on = [cloudflare_zero_trust_tunnel_cloudflared_config.cms, cloudflare_zero_trust_access_application.app]
}

# ---- WAF: 正規表現を使わず、Freeプランの上限(5ルール)に収める ----
# 注意: ゾーンのカスタムルールは1つのまとまり。既存ルールがあるゾーンでは
# 先に terraform import し、ここへ書き写してから適用する(そのまま適用すると置き換わる)。

resource "cloudflare_ruleset" "custom" {
  count   = var.manage_waf ? 1 : 0
  zone_id = var.zone_id
  name    = "clean-migrate custom rules"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [
    {
      ref         = "public_no_cms"
      description = "公開側: 存在しないPHP・WordPress管理系・隠しファイルへの探索を止める"
      action      = "block"
      expression  = "(http.host in {${local.public_hosts}} and (lower(http.request.uri.path) contains \".php\" or starts_with(lower(http.request.uri.path), \"/wp-admin\") or starts_with(lower(http.request.uri.path), \"/wp-json\") or (http.request.uri.path contains \"/.\" and not starts_with(http.request.uri.path, \"/.well-known/\"))))"
    },
    {
      ref         = "public_read_only"
      description = "公開側: 静的サイトなので読み取り以外のメソッドを止める"
      action      = "block"
      enabled     = var.public_read_only
      expression  = "(http.host in {${local.public_hosts}} and not http.request.method in {\"GET\" \"HEAD\" \"OPTIONS\"})"
    },
    {
      ref         = "cms_no_xmlrpc"
      description = "管理側: xmlrpc.php を止める"
      action      = "block"
      expression  = "(http.host eq \"${var.cms_hostname}\" and lower(http.request.uri.path) contains \"/xmlrpc.php\")"
    }
  ]
}

resource "cloudflare_ruleset" "ratelimit" {
  count   = var.manage_waf ? 1 : 0
  zone_id = var.zone_id
  name    = "clean-migrate rate limit"
  kind    = "zone"
  phase   = "http_ratelimit"
  rules = [{
    ref         = "login"
    description = "ログイン試行の連打を止める"
    action      = "block"
    expression  = "(http.request.uri.path eq \"/wp-login.php\")"
    ratelimit = {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 10
      requests_per_period = 5
      mitigation_timeout  = 10
    }
  }]
}

# Pro以上: Cloudflare Managed Ruleset。FreeはFree Managed Rulesetが標準で働く
resource "cloudflare_ruleset" "managed" {
  count   = var.manage_waf && var.enable_managed_ruleset ? 1 : 0
  zone_id = var.zone_id
  name    = "clean-migrate managed rules"
  kind    = "zone"
  phase   = "http_request_firewall_managed"
  rules = [{
    ref               = "cloudflare_managed"
    description       = "Cloudflare Managed Ruleset"
    action            = "execute"
    expression        = "true"
    action_parameters = { id = "efb7b8c949ac4650a09736fc376e9aee" }
  }]
}
