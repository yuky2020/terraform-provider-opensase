package provider

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func plan(c ...plancheck.PlanCheck) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: c}
}

func oidcHCL(clientID, secret, role string) string {
	return fmt.Sprintf(`
resource "opensase_oidc" "o" {
  issuer      = "https://idp.example.com"
  client_id   = %q
  group_roles = { "sase-admins" = %q }
  %s
}
`, clientID, role, secret)
}

func TestOIDC(t *testing.T) {
	call, f := startServer(t)
	const name = "opensase_oidc.o"
	secret := func(s string, version int) string {
		return fmt.Sprintf("client_secret_wo = %q\n  client_secret_wo_version = %d", s, version)
	}
	noSecretInState := func(s *terraform.State) error {
		raw, err := json.Marshal(s)
		if err == nil && strings.Contains(string(raw), "s3cret") {
			err = errors.New("the client secret is in the state")
		}
		return err
	}
	action := func(a plancheck.ResourceActionType) resource.ConfigPlanChecks {
		return plan(plancheck.ExpectResourceAction(name, a))
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: oidcHCL("a", "", "owner"), ExpectError: regexp.MustCompile("Invalid role")},
			{Config: oidcHCL("a ", "", "admin"), ExpectError: regexp.MustCompile("Invalid value")},
			{Config: oidcHCL("a", `client_secret_wo = "s3cret"`, "admin"), ExpectError: regexp.MustCompile("go together")},
			{Config: oidcHCL("a", secret("s3cret-1", 1), "admin"), Check: resource.ComposeAggregateTestCheckFunc(
				noSecretInState,
				resource.TestCheckResourceAttr(name, "has_client_secret", "true"),
				resource.TestCheckResourceAttrSet(name, "redirect_url"))},
			{Config: oidcHCL("a", secret("s3cret-1", 1), "admin"), ConfigPlanChecks: plan(plancheck.ExpectEmptyPlan())},
			{Config: oidcHCL("a", secret("s3cret-2", 2), "viewer"), ConfigPlanChecks: action(plancheck.ResourceActionUpdate), Check: noSecretInState},
			{ResourceName: name, ImportState: true, ImportStateId: "other", ExpectError: regexp.MustCompile("Wrong tenant")},
			// A change in the portal shows up as a difference.
			{PreConfig: call(http.MethodPut, "/oidc", `{"issuer":"https://idp.example.com","clientId":"b","groupRoles":{"x":"admin"}}`),
				Config: oidcHCL("a", secret("s3cret-2", 2), "viewer"), PlanOnly: true, ExpectNonEmptyPlan: true},
			// So does a secret that somebody removed there.
			{PreConfig: func() {
				call(http.MethodDelete, "/oidc", "")()
				call(http.MethodPut, "/oidc", `{"issuer":"https://idp.example.com","clientId":"a","groupRoles":{"sase-admins":"viewer"}}`)()
			}, Config: oidcHCL("a", secret("s3cret-3", 2), "viewer"), ConfigPlanChecks: action(plancheck.ResourceActionUpdate),
				Check: resource.TestCheckResourceAttr(name, "has_client_secret", "true")},
			// Without a replacement the Control Plane would keep the old secret.
			{Config: oidcHCL("a", "", "viewer"), ConfigPlanChecks: action(plancheck.ResourceActionReplace),
				Check: resource.TestCheckResourceAttr(name, "has_client_secret", "false")},
			{PreConfig: call(http.MethodDelete, "/oidc", ""), Config: oidcHCL("a", "", "viewer"), ConfigPlanChecks: action(plancheck.ResourceActionCreate)},
		},
	})
	if f == nil {
		return
	}
	if f.oidc != nil {
		t.Error("destroy left the OIDC sign-in")
	}
	if want := []string{"s3cret-1", "s3cret-2", "", "", "s3cret-3", "", ""}; !slices.Equal(f.secrets, want) {
		t.Errorf("secrets sent: %q, want %q", f.secrets, want)
	}
}

func TestOIDCExisting(t *testing.T) {
	call, _ := startServer(t)
	call(http.MethodPut, "/oidc", `{"issuer":"https://idp.example.com","clientId":"a","clientSecret":"x","groupRoles":{"sase-admins":"admin"}}`)()
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: oidcHCL("b", "", "admin"), ExpectError: regexp.MustCompile("already has OIDC sign-in")},
			{Config: oidcHCL("a", "", "admin"), ResourceName: "opensase_oidc.o", ImportState: true, ImportStateIdFunc: tenantID(t), ImportStatePersist: true},
			// The imported secret stays, although the configuration does not name it.
			{Config: oidcHCL("a", "", "admin"), ConfigPlanChecks: plan(plancheck.ExpectEmptyPlan()),
				Check: resource.TestCheckResourceAttr("opensase_oidc.o", "has_client_secret", "true")},
		},
	})
}

func samlMetadata(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">` +
		`<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing">` +
		`<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` + base64.StdEncoding.EncodeToString(der) +
		`</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService ` +
		`Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`
}

func TestSAML(t *testing.T) {
	call, f := startServer(t)
	const name = "opensase_saml.s"
	// The heredoc ends with a newline, which the Control Plane does not keep.
	xml := "idp_metadata_xml = <<EOT\n" + samlMetadata(t) + "\nEOT"
	conf := func(metadata, role string) string {
		return "resource \"opensase_saml\" \"s\" {\n  " + metadata + "\n  group_attribute = \"groups\"\n  group_roles = { ops = \"" + role + "\" }\n}\n"
	}
	steps := []resource.TestStep{
		{Config: conf("", "admin"), ExpectError: regexp.MustCompile("exactly one")},
		{Config: conf(xml, "admin"), Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(name, "idp_entity_id", "https://idp.example.com"),
			resource.TestCheckResourceAttrSet(name, "acs_url"),
			resource.TestCheckResourceAttrSet(name, "sp_certificate"))},
		{Config: conf(xml, "admin"), ConfigPlanChecks: plan(plancheck.ExpectEmptyPlan())},
		{Config: conf(xml, "viewer"), ConfigPlanChecks: plan(plancheck.ExpectResourceAction(name, plancheck.ResourceActionUpdate))},
		{ResourceName: name, ImportState: true, ImportStateIdFunc: tenantID(t), ImportStateVerify: true, ImportStateVerifyIgnore: []string{"idp_metadata_xml"}},
		{Config: conf(xml, "viewer") + oidcHCL("a", "", "admin"), ExpectError: regexp.MustCompile(`HTTP\s+409`)},
		{PreConfig: call(http.MethodDelete, "/saml", ""), Config: conf(xml, "viewer"),
			ConfigPlanChecks: plan(plancheck.ExpectResourceAction(name, plancheck.ResourceActionCreate))},
	}
	if f != nil { // a real Control Plane would load the URL
		steps = append(steps, resource.TestStep{Config: conf(`idp_metadata_url = "https://idp.example.com/metadata"`, "viewer"),
			Check: resource.TestCheckNoResourceAttr(name, "idp_metadata_xml")})
	}
	resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: factories, Steps: steps})
	if f != nil && f.saml != nil {
		t.Error("destroy left the SAML sign-in")
	}
}

// A change made between the plan and the apply stops the apply.
func TestSignInChangedAfterPlan(t *testing.T) {
	call, f := startServer(t)
	portal := func(clientID string) func() {
		return call(http.MethodPut, "/oidc", `{"issuer":"https://idp.example.com","clientId":"`+clientID+`","groupRoles":{"sase-admins":"admin"}}`)
	}
	portal("probe")()
	etag, err := testClient(t).Do(t.Context(), http.MethodGet, "/oidc", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if etag == "" {
		t.Skip("this Control Plane has no versions of the sign-in")
	}
	call(http.MethodDelete, "/oidc", "")()
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: oidcHCL("a", "", "admin"), ConfigPlanChecks: plan(planHook(portal("portal"))), ExpectError: regexp.MustCompile("already has OIDC sign-in")},
			{PreConfig: call(http.MethodDelete, "/oidc", ""), Config: oidcHCL("a", "", "admin")},
			{Config: oidcHCL("b", "", "admin"), ConfigPlanChecks: plan(planHook(portal("portal"))), ExpectError: regexp.MustCompile("changed after the plan")},
			// The next plan starts from the change, and its apply goes through; so does the one after it.
			{Config: oidcHCL("b", "", "admin"), ConfigPlanChecks: plan(plancheck.ExpectResourceAction("opensase_oidc.o", plancheck.ResourceActionUpdate))},
			{Config: oidcHCL("c", "", "admin")},
			{Config: oidcHCL("c", "", "admin"), Destroy: true, ConfigPlanChecks: plan(planHook(portal("portal"))), ExpectError: regexp.MustCompile("changed after the plan")},
			{Config: oidcHCL("c", "", "admin")},
		},
	})
	if f != nil && f.oidc != nil {
		t.Error("destroy left the OIDC sign-in")
	}
}

// Before 1.3 the Control Plane sends no ETag: everything else still works.
func TestSignInWithoutETag(t *testing.T) {
	_, f := startServer(t)
	if f == nil {
		t.Skip("the other tests cover a real Control Plane")
	}
	f.noETag = true
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps:                    []resource.TestStep{{Config: oidcHCL("a", "", "admin")}, {Config: oidcHCL("b", "", "admin")}},
	})
}

// tenantID asks the Control Plane for the tenant of the test token, which is the import ID.
func tenantID(t *testing.T) resource.ImportStateIdFunc {
	return func(*terraform.State) (string, error) { return testClient(t).Tenant(), nil }
}
