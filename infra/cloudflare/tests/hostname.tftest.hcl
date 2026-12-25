# terraform test で実行する。Cloudflareには接続しない(偽の応答を使う)
mock_provider "cloudflare" {
  mock_data "cloudflare_zone" {
    defaults = { name = "example.co.jp" }
  }
}

variables {
  account_id       = "00000000000000000000000000000000"
  zone_id          = "00000000000000000000000000000000"
  team_name        = "example"
  public_hostnames = ["www.example.co.jp"]
  cms_hostname     = "cms.example.co.jp"
  cms_emails       = ["owner@example.com"]
  preview_hostname = "preview.example.co.jp"
  preview_emails   = ["owner@example.com"]
}

run "one_level_is_accepted" {
  command = plan
}

run "nested_cms_is_refused" {
  command = plan
  variables { cms_hostname = "cms.shop.example.co.jp" }
  expect_failures = [cloudflare_zero_trust_access_policy.allow]
}

run "nested_preview_is_refused" {
  command = plan
  variables { preview_hostname = "a.preview.example.co.jp" }
  expect_failures = [cloudflare_zero_trust_access_policy.allow]
}

run "other_domain_is_refused" {
  command = plan
  variables { cms_hostname = "cms.example.com" }
  expect_failures = [cloudflare_zero_trust_access_policy.allow]
}
