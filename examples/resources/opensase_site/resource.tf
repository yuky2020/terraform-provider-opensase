resource "opensase_site" "milan" {
  name    = "milan"
  mode    = "nat"
  subnets = ["10.60.0.0/24"]
}
