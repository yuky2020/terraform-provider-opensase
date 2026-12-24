variable "oidc_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "opensase_oidc" "main" {
  issuer    = "https://idp.example.com"
  client_id = "opensase"

  client_secret_wo         = var.oidc_client_secret
  client_secret_wo_version = 1 # raise it when the secret changes

  group_roles = {
    "sase-admins"  = "admin"
    "sase-support" = "viewer"
  }
}
