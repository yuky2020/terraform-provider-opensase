resource "opensase_saml" "main" {
  idp_metadata_xml = file("idp-metadata.xml") # or idp_metadata_url
  group_attribute  = "groups"

  group_roles = {
    "sase-admins" = "admin"
  }
}
