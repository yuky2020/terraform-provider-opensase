resource "opensase_policy" "main" {
  json = file("policy.json")
}
