provider "opensase" {
  url         = "https://sase.example.com:9443"
  ca_cert_pem = file("root.crt")
  # Set the token in OPENSASE_TOKEN.
}
