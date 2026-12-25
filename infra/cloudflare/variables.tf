variable "account_id" { type = string }
variable "zone_id" { type = string }

variable "team_name" {
  type        = string
  description = "Zero Trustのチーム名(<ここ>.cloudflareaccess.com)"
}

variable "public_hostnames" {
  type        = list(string)
  description = "公開サイトのホスト名"
  validation {
    condition     = length(var.public_hostnames) > 0
    error_message = "公開ホスト名を1つ以上指定してください。"
  }
}

variable "cms_hostname" {
  type        = string
  description = "管理画面のホスト名。公開ホスト名とは別にし、cms.example.com のように1段にする(二重は無料の証明書では開けない)"
  validation {
    condition     = !contains(var.public_hostnames, var.cms_hostname)
    error_message = "cms_hostname は公開ホスト名と別にしてください。"
  }
}

variable "cms_emails" {
  type        = list(string)
  description = "管理画面を開ける人"
  validation {
    condition     = length(var.cms_emails) > 0 && alltrue([for e in var.cms_emails : can(regex("^[^@*\\s]+@[^@*\\s]+$", e))])
    error_message = "個人のメールアドレスを1つ以上指定してください(ワイルドカード不可)。"
  }
}

variable "cms_auth_method" {
  type        = string
  default     = null
  description = "IdPがamrを渡す場合の必須認証方式。例: mfa、hwk(物理キー)"
}

variable "allowed_idps" {
  type        = list(string)
  default     = []
  description = "使うIdPのID。空ならアカウントの全IdP"
}

variable "preview_hostname" {
  type        = string
  default     = null
  description = "切替前の確認用サイトのホスト名。使わないなら null"
}

variable "preview_emails" {
  type        = list(string)
  default     = []
  description = "確認用サイトを開ける人(お客様など)"
  validation {
    condition     = var.preview_hostname == null || length(var.preview_emails) > 0
    error_message = "確認用サイトを使うときは preview_emails を指定してください。"
  }
}

variable "manage_waf" {
  type        = bool
  default     = false
  description = "このゾーンのWAFカスタムルールとレート制限を管理する。既存ルールを確認してから true にする"
}

variable "public_read_only" {
  type        = bool
  default     = true
  description = "公開側でPOSTなどを止める。公開ホストに問い合わせフォームのAPIを置くなら false"
}

variable "enable_managed_ruleset" {
  type        = bool
  default     = false
  description = "Cloudflare Managed Ruleset(Pro以上)"
}
