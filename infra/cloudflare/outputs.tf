output "tunnel_id" {
  description = "ダッシュボードの Networking > Tunnels でこのトンネルのトークンを取得し、cms/.env に入れる"
  value       = cloudflare_zero_trust_tunnel_cloudflared.cms.id
}

output "access_aud" {
  value = { for k, v in cloudflare_zero_trust_access_application.app : k => v.aud }
}
