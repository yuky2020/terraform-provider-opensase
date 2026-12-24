# Terraform provider for OpenSASE

Manages a tenant of an [OpenSASE](https://github.com/yuky2020/opensase) Control Plane with Terraform
or OpenTofu: the policy, the branch sites, the data retention and the sign-in with OIDC or SAML.

**Status: in development, not published yet.** There is no release and it is not in a registry. The
design is [ADR-0064](https://github.com/yuky2020/opensase/blob/main/docs/adr/0064-terraform-provider.md).
Tested with OpenSASE 1.2.0.

## Example

```hcl
terraform {
  required_providers {
    opensase = { source = "yuky2020/opensase" }
  }
}

provider "opensase" {
  url = "https://sase.example.com:9443"
  # The token comes from OPENSASE_TOKEN, the root CA from the file in OPENSASE_CA.
}

resource "opensase_policy" "main" {
  json = file("policy.json") # the format of `opensasectl policy set`
}

resource "opensase_site" "milan" {
  name    = "milan"
  mode    = "nat"
  subnets = ["10.60.0.0/24"]
}
```

Create the token with the smallest role that works: `policy-editor` for the policy, `admin` for
everything else.

```bash
opensasectl admin-token add -tenant acme -name terraform -role policy-editor -token-out token.txt
```

## What to expect

- **Existing policy or sign-in:** the provider does not replace one it does not know. Import it first:
  `terraform import opensase_policy.main acme`.
- **Changes in the portal:** the next plan shows them. If somebody saves the policy between the plan
  and the apply, the apply stops and writes nothing.
- **Destroy:** the policy and the retention stay in force. Sites and the
  OIDC or SAML sign-in are deleted: keep another way into the portal.
- **From OIDC to SAML, or back:** a tenant has one of the two. Remove the first in one apply and add
  the second in the next.
- **Secrets:** the provider does not manage objects that return a secret, because Terraform would
  keep it in the state file. The OIDC client secret is a write-only argument: it is sent, never
  stored, and needs Terraform or OpenTofu 1.11. The policy itself is in the state: protect the state like the policy.
- **Token:** the tenant comes from the token. The super-admin token is refused.

The reference is in [docs](docs/index.md).

## Development

```bash
go test ./...                  # against a fake Control Plane; downloads Terraform for the tests
scripts/acceptance.sh 1.2.0    # against a real one in a container (needs Docker)
go generate ./...              # updates docs/
```

To try a local build, run `go install .` and add a
[development override](https://developer.hashicorp.com/terraform/cli/config/config-file#development-overrides-for-provider-developers)
for `yuky2020/opensase`.

## Licence

Apache-2.0. See [LICENSE](LICENSE). Report security problems as described in the
[OpenSASE security policy](https://github.com/yuky2020/opensase/security/policy).
