package provider

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/yuky2020/terraform-provider-opensase/internal/client"
)

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"opensase": providerserver.NewProtocol6WithError(New("test")()),
}

// fake is a small Control Plane with one tenant.
type fake struct {
	mu        sync.Mutex
	role      string
	policy    json.RawMessage
	sites     map[string]site
	retention retention
	oidc      *oidc
	saml      *saml
	secrets   []string // the client secret of each write, "" when it was left out
	noETag    bool     // like a Control Plane before 1.3: no versions of the sign-in
	version   int
}

// signIn applies the conditions of a request for the sign-in and sets the ETag of the reply.
// It reports whether the request may go on.
func (f *fake) signIn(w http.ResponseWriter, r *http.Request, exists bool) bool {
	if f.noETag {
		return true
	}
	tag := func() string { return fmt.Sprintf(`"v%d"`, f.version) }
	match := r.Header.Get("If-Match")
	if match != "" && (!exists || match != tag()) || exists && r.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(412)
		return false
	}
	if r.Method == "PUT" {
		f.version++
	}
	w.Header().Set("ETag", tag())
	return true
}

func etagOf(b []byte) string {
	var v any
	_ = json.Unmarshal(b, &v)
	c, _ := json.Marshal(v)
	sum := sha256.Sum256(c)
	return `"` + hex.EncodeToString(sum[:12]) + `"`
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Header.Get("Authorization") != "Bearer good" {
		reply(401, map[string]string{"error": "unauthorized"})
		return
	}
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/v1/admin/whoami" {
		reply(200, map[string]string{"role": f.role, "tenantId": "acme"})
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/v1/admin/tenants/acme")
	id := strings.TrimPrefix(p, "/sites/")
	switch {
	case r.Method == "GET" && p == "/policy":
		w.Header().Set("ETag", etagOf(f.policy))
		reply(200, f.policy)
	case r.Method == "PUT" && p == "/policy":
		if m := r.Header.Get("If-Match"); m != "" && m != etagOf(f.policy) {
			reply(412, map[string]string{"error": "changed"})
			return
		}
		// The real server fills in values: here, an empty list.
		var v map[string]any
		_ = json.Unmarshal(body, &v)
		if v["dns"] == nil {
			v["dns"] = map[string]any{}
		}
		f.policy, _ = json.Marshal(v)
		w.Header().Set("ETag", etagOf(f.policy))
		w.WriteHeader(204)
	case r.Method == "GET" && p == "/retention":
		reply(200, f.retention)
	case r.Method == "PUT" && p == "/retention":
		_ = json.Unmarshal(body, &f.retention)
		reply(200, f.retention)
	case p == "/oidc" && r.Method == "PUT":
		var v oidc
		_ = json.Unmarshal(body, &v)
		if f.saml != nil {
			reply(409, map[string]string{"error": "SAML is configured"})
			return
		}
		if !f.signIn(w, r, f.oidc != nil) {
			return
		}
		f.secrets = append(f.secrets, v.ClientSecret)
		v.HasSecret = v.ClientSecret != "" || f.oidc != nil && f.oidc.HasSecret
		v.ClientSecret, v.RedirectURL = "", "https://cp.example/callback"
		f.oidc = &v
		reply(200, v)
	case p == "/oidc" && f.oidc == nil, p == "/saml" && f.saml == nil && r.Method != "PUT":
		reply(404, map[string]string{"error": "not configured"})
	case (p == "/oidc" || p == "/saml") && r.Method != "PUT" && !f.signIn(w, r, true):
	case p == "/oidc" && r.Method == "DELETE":
		f.oidc = nil
		w.WriteHeader(204)
	case p == "/oidc":
		reply(200, f.oidc)
	case p == "/saml" && r.Method == "PUT":
		var v saml
		_ = json.Unmarshal(body, &v)
		if f.oidc != nil {
			reply(409, map[string]string{"error": "OIDC is configured"})
			return
		}
		if !f.signIn(w, r, f.saml != nil) {
			return
		}
		v.IDPMetadataXML = strings.TrimSpace(v.IDPMetadataXML)
		v.IDPEntityID, v.EntityID, v.ACSURL = "https://idp.example.com", "https://cp.example/sp", "https://cp.example/acs"
		v.MetadataURL, v.SPCertificate = "https://cp.example/metadata", "PEM"
		f.saml = &v
		reply(200, v)
	case p == "/saml" && r.Method == "DELETE":
		f.saml = nil
		w.WriteHeader(204)
	case p == "/saml":
		reply(200, f.saml)
	case r.Method == "GET" && p == "/connectors":
		reply(200, []connectorData{{ID: "c1", Name: "dc", Group: "datacenter"}})
	case r.Method == "GET" && p == "/sites":
		out := []site{}
		for _, s := range f.sites {
			out = append(out, s)
		}
		reply(200, out)
	case r.Method == "POST" && p == "/sites":
		var s site
		_ = json.Unmarshal(body, &s)
		s.ID = "site-1"
		f.sites[s.ID] = s
		reply(201, s)
	case f.sites[id].ID == "":
		reply(404, map[string]string{"error": "site not found"})
	case r.Method == "PUT":
		var s site
		_ = json.Unmarshal(body, &s)
		s.ID = id
		f.sites[id] = s
		reply(200, s)
	case r.Method == "DELETE":
		delete(f.sites, id)
		w.WriteHeader(204)
	default:
		reply(200, f.sites[id])
	}
}

// server points the provider at a Control Plane: the fake, or a real one when OPENSASE_ACC=1
// (with OPENSASE_URL, OPENSASE_TOKEN and OPENSASE_CA of a tenant without a policy).
// edit changes the policy behind Terraform's back.
func server(t *testing.T) (edit func(json string) func()) {
	t.Helper()
	call, _ := startServer(t)
	return func(policy string) func() { return call(http.MethodPut, "/policy", policy) }
}

// startServer returns a function that calls the Admin API behind Terraform's back, and the fake
// (nil with a real Control Plane).
func startServer(t *testing.T) (call func(method, path, json string) func(), f *fake) {
	t.Helper()
	if os.Getenv("OPENSASE_ACC") == "" {
		f = &fake{role: "tenant", policy: json.RawMessage(`{"defaultAction":"","rules":null}`), sites: map[string]site{}}
		srv := httptest.NewTLSServer(f)
		t.Cleanup(srv.Close)
		ca := t.TempDir() + "/ca.pem"
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OPENSASE_URL", srv.URL)
		t.Setenv("OPENSASE_TOKEN", "good")
		t.Setenv("OPENSASE_CA", ca)
	}
	return func(method, path, body string) func() {
		return func() {
			var in any
			if body != "" {
				in = json.RawMessage(body)
			}
			if _, err := testClient(t).Do(t.Context(), method, path, "", in, nil); err != nil {
				t.Fatal(err)
			}
		}
	}, f
}

func testClient(t *testing.T) *client.Client {
	t.Helper()
	ca, err := os.ReadFile(os.Getenv("OPENSASE_CA"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(t.Context(), os.Getenv("OPENSASE_URL"), os.Getenv("OPENSASE_TOKEN"), ca)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const (
	policyA = `{"defaultAction":"allow","rules":[{"id":"r1","action":"block","match":{"domains":["bad.example"]}}]}`
	policyB = `{"defaultAction":"block","rules":[{"id":"r1","action":"allow","match":{"domains":["good.example"]}}]}`
)

func policyHCL(json string) string {
	return "resource \"opensase_policy\" \"p\" {\n  json = <<EOT\n" + json + "\nEOT\n}\n"
}

func TestPolicy(t *testing.T) {
	edit := server(t)
	noChange := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyHCL(policyA), Check: resource.TestCheckResourceAttrSet("opensase_policy.p", "etag")},
			// Other spaces and key order are the same policy.
			{Config: policyHCL(`{ "rules": [{"match": {"domains":["bad.example"]}, "action":"block", "id":"r1"}], "defaultAction": "allow" }`), ConfigPlanChecks: noChange},
			{Config: policyHCL(policyB)},
			// A change in the portal shows up as a difference, and an apply settles it.
			{PreConfig: edit(policyA), Config: policyHCL(policyB), PlanOnly: true, ExpectNonEmptyPlan: true},
			{Config: policyHCL(policyB)},
			{Config: policyHCL(policyB), ConfigPlanChecks: noChange},
			{Config: policyHCL(`{"noSuchField":1`), ExpectError: regexp.MustCompile(`(?i)json`)},
			// Destroy leaves the policy; creating it again needs an import unless it is the same.
			{Config: "data \"opensase_policy\" \"now\" {}", Check: resource.TestMatchResourceAttr("data.opensase_policy.now", "json", regexp.MustCompile(`good\.example`))},
			{Config: policyHCL(policyA), ExpectError: regexp.MustCompile("already has a policy")},
			{Config: policyHCL(policyB), ResourceName: "opensase_policy.p", ImportState: true, ImportStateId: "other", ExpectError: regexp.MustCompile("Wrong tenant")},
		},
	})
}

// TestPolicyConflict changes the policy between the plan and the apply.
func TestPolicyConflict(t *testing.T) {
	if os.Getenv("OPENSASE_ACC") != "" {
		t.Skip("needs a tenant without a policy")
	}
	edit := server(t)
	during := planHook(edit(`{"defaultAction":"allow","rules":[]}`))
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyHCL(policyA)},
			{Config: policyHCL(policyB), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{during}},
				ExpectError: regexp.MustCompile("changed after the plan")},
		},
	})
}

func TestSiteAndRetention(t *testing.T) {
	server(t)
	conf := func(name, subnet string, days string) string {
		return `
resource "opensase_site" "s" {
  name    = "` + name + `"
  mode    = "nat"
  subnets = ["` + subnet + `", "10.61.0.0/24"]
}
resource "opensase_retention" "r" {
  flow_days       = ` + days + `
  experience_days = 7
}
data "opensase_connectors" "all" {}
data "opensase_sites" "all" { depends_on = [opensase_site.s] }
`
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             func(s *terraform.State) error { return nil },
		Steps: []resource.TestStep{
			{Config: conf("milan", "10.60.0.7/24", "30"), ExpectError: regexp.MustCompile("host bits")},
			{Config: conf("milan", "10.60.0.0/24", "30"), Check: resource.TestCheckResourceAttr("data.opensase_sites.all", "sites.0.name", "milan")},
			{Config: conf("rome", "10.60.0.0/24", "20"), Check: resource.TestCheckResourceAttr("opensase_retention.r", "flow_days", "20")},
			{ResourceName: "opensase_site.s", ImportState: true, ImportStateVerify: true},
			{Config: conf("rome", "10.60.0.0/24", "20"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
		},
	})
}

func TestClientRefusals(t *testing.T) {
	f := &fake{role: "super"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for _, tc := range []struct {
		name, url, token, want string
		ca                     []byte
	}{
		{"super-admin", srv.URL, "good", "super-admin", ca},
		{"bad token", srv.URL, "bad", "unauthorized", ca},
		{"unknown CA", srv.URL, "good", "certificate", nil},
		{"plain http", "http://cp.example", "good", "https", ca},
		{"no PEM", srv.URL, "good", "PEM", []byte("x")},
	} {
		_, err := client.New(t.Context(), tc.url, tc.token, tc.ca)
		if err == nil || !strings.Contains(err.Error(), tc.want) || bytes.Contains([]byte(err.Error()), []byte("Bearer")) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestUnset(t *testing.T) {
	for in, want := range map[string]bool{
		`{}`: true, `{"defaultAction":"allow","rules":null,"dns":{"x":[]},"lockdown":false}`: true,
		`{"rules":[{}]}`: false, `{"lockdown":true}`: false, `{"dns":{"blocklists":["a"]}}`: false, `x`: false,
	} {
		if got := unset([]byte(in)); got != want {
			t.Errorf("unset(%s) = %v", in, got)
		}
	}
}
