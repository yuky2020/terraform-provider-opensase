// Package provider implements the Terraform provider for OpenSASE (ADR-0064 of OpenSASE).
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/yuky2020/terraform-provider-opensase/internal/client"
)

type opensase struct{ version string }

// New returns the provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &opensase{version: version} }
}

type providerModel struct {
	URL       types.String `tfsdk:"url"`
	Token     types.String `tfsdk:"token"`
	CACertPEM types.String `tfsdk:"ca_cert_pem"`
}

func (p *opensase) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "opensase"
	resp.Version = p.version
}

func (p *opensase) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages one tenant of an [OpenSASE](https://github.com/yuky2020/opensase) Control Plane. The token decides which tenant.",
		Attributes: map[string]schema.Attribute{
			"url": schema.StringAttribute{Optional: true,
				MarkdownDescription: "Control Plane address, `https://host[:port]`. Default: `OPENSASE_URL`."},
			"token": schema.StringAttribute{Optional: true, Sensitive: true,
				MarkdownDescription: "Tenant admin token. The role `policy-editor` is enough for `opensase_policy`; the other resources need `admin`. The super-admin token is refused. Default: `OPENSASE_TOKEN`."},
			"ca_cert_pem": schema.StringAttribute{Optional: true,
				MarkdownDescription: "Root CA of the Control Plane, as PEM text. Default: the file named by `OPENSASE_CA`, or else the system roots."},
		},
	}
}

func (p *opensase) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for name, v := range map[string]types.String{"url": m.URL, "token": m.Token, "ca_cert_pem": m.CACertPEM} {
		if v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Unknown value", "The provider needs this value before the plan.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	or := func(v types.String, env string) string {
		if !v.IsNull() {
			return v.ValueString()
		}
		return os.Getenv(env)
	}
	url, token, ca := or(m.URL, "OPENSASE_URL"), or(m.Token, "OPENSASE_TOKEN"), []byte(m.CACertPEM.ValueString())
	if url == "" {
		resp.Diagnostics.AddAttributeError(path.Root("url"), "Missing Control Plane address", "Set `url` or OPENSASE_URL.")
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "Missing token", "Set OPENSASE_TOKEN (preferred) or `token`.")
	}
	if f := os.Getenv("OPENSASE_CA"); m.CACertPEM.IsNull() && f != "" {
		var err error
		if ca, err = os.ReadFile(f); err != nil { //nolint:gosec // the user names the file
			resp.Diagnostics.AddAttributeError(path.Root("ca_cert_pem"), "Cannot read OPENSASE_CA", err.Error())
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := client.New(ctx, url, token, ca)
	if err != nil {
		resp.Diagnostics.AddError("Cannot use the Control Plane", err.Error())
		return
	}
	resp.ResourceData, resp.DataSourceData = c, c
}

func (p *opensase) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newPolicyResource, newSiteResource, newRetentionResource, newOIDCResource, newSAMLResource}
}

func (p *opensase) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{newPolicyData, newSitesData, newConnectorsData}
}

// configured holds the client that the provider hands to resources and data sources.
type configured struct{ c *client.Client }

func (r *configured) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	r.c, _ = req.ProviderData.(*client.Client)
}
