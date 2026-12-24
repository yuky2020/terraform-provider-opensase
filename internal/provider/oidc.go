package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type oidcResource struct{ signIn }

func newOIDCResource() resource.Resource {
	return &oidcResource{signIn{kind: "OIDC", path: "/oidc"}}
}

type oidcModel struct {
	ID            types.String `tfsdk:"id"`
	Issuer        types.String `tfsdk:"issuer"`
	ClientID      types.String `tfsdk:"client_id"`
	Secret        types.String `tfsdk:"client_secret_wo"`
	SecretVersion types.Int64  `tfsdk:"client_secret_wo_version"`
	GroupRoles    types.Map    `tfsdk:"group_roles"`
	HasSecret     types.Bool   `tfsdk:"has_client_secret"`
	RedirectURL   types.String `tfsdk:"redirect_url"`
}

type oidc struct {
	Issuer       string            `json:"issuer"`
	ClientID     string            `json:"clientId"`
	ClientSecret string            `json:"clientSecret,omitempty"`
	HasSecret    bool              `json:"hasSecret,omitempty"`
	GroupRoles   map[string]string `json:"groupRoles"`
	RedirectURL  string            `json:"redirectUrl,omitempty"`
}

func (r *oidcResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc"
}

func (r *oidcResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Sign-in with an OpenID Connect provider, for the portal and for enrolling devices. " + signInNotes,
		Attributes: map[string]schema.Attribute{
			"id":        schema.StringAttribute{Computed: true, MarkdownDescription: "The tenant."},
			"issuer":    schema.StringAttribute{Required: true, MarkdownDescription: "Issuer URL of the identity provider, `https://...`."},
			"client_id": schema.StringAttribute{Required: true, MarkdownDescription: "Client ID registered at the identity provider."},
			"client_secret_wo": schema.StringAttribute{Optional: true, Sensitive: true, WriteOnly: true,
				MarkdownDescription: "Client secret. Terraform sends it but never stores it in the plan or the state, so it cannot see a new value: " +
					"raise `client_secret_wo_version` to send it again. Leave it out for a public client. Needs Terraform or OpenTofu 1.11."},
			"client_secret_wo_version": schema.Int64Attribute{Optional: true,
				MarkdownDescription: "Any number; change it whenever `client_secret_wo` changes. Removing both replaces the resource, because the Control Plane otherwise keeps the old secret.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplaceIf(
					func(_ context.Context, req planmodifier.Int64Request, resp *int64planmodifier.RequiresReplaceIfFuncResponse) {
						resp.RequiresReplace = !req.StateValue.IsNull() && req.PlanValue.IsNull()
					}, "Removing the secret replaces the resource.", "Removing the secret replaces the resource.")}},
			"group_roles":       groupRolesAttribute(),
			"has_client_secret": schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether the Control Plane holds a client secret."},
			"redirect_url":      fixedAttribute("Redirect URL to register at the identity provider."),
		},
	}
}

func (r *oidcResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m oidcModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkTrimmed("issuer", m.Issuer, &resp.Diagnostics)
	checkTrimmed("client_id", m.ClientID, &resp.Diagnostics)
	checkGroupRoles(m.GroupRoles, &resp.Diagnostics)
	if !m.Secret.IsUnknown() && !m.SecretVersion.IsUnknown() && m.Secret.IsNull() != m.SecretVersion.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("client_secret_wo_version"), "Secret and version go together",
			"Set both client_secret_wo and client_secret_wo_version, or neither.")
	}
	if !m.Secret.IsNull() && !m.Secret.IsUnknown() && m.Secret.ValueString() == "" {
		resp.Diagnostics.AddAttributeError(path.Root("client_secret_wo"), "Empty secret", "Leave the argument out for a client without a secret.")
	}
}

// api builds the request. The secret is only in the configuration, never in the plan. It is sent
// on each write: without it the Control Plane keeps the one it has.
func (m oidcModel) api(ctx context.Context, secret types.String, diags *diag.Diagnostics) oidc {
	v := oidc{Issuer: m.Issuer.ValueString(), ClientID: m.ClientID.ValueString(), ClientSecret: secret.ValueString()}
	diags.Append(m.GroupRoles.ElementsAs(ctx, &v.GroupRoles, false)...)
	return v
}

func (r *oidcResource) from(ctx context.Context, m *oidcModel, v oidc, diags *diag.Diagnostics) {
	m.ID, m.Issuer, m.ClientID = types.StringValue(r.c.Tenant()), types.StringValue(v.Issuer), types.StringValue(v.ClientID)
	m.Secret, m.HasSecret, m.RedirectURL = types.StringNull(), types.BoolValue(v.HasSecret), types.StringValue(v.RedirectURL)
	roles, d := types.MapValueFrom(ctx, types.StringType, v.GroupRoles)
	diags.Append(d...)
	m.GroupRoles = roles
}

func (r *oidcResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m oidcModel
	var secret types.String
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret_wo"), &secret)...)
	in, out := m.api(ctx, secret, &resp.Diagnostics), oidc{}
	if !resp.Diagnostics.HasError() {
		r.create(ctx, in, &out, resp.Private, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		r.from(ctx, &m, out, &resp.Diagnostics)
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *oidcResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m oidcModel
	var out oidc
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if found := r.read(ctx, &out, resp.Private, &resp.Diagnostics); resp.Diagnostics.HasError() {
		return
	} else if !found {
		resp.State.RemoveResource(ctx)
		return
	}
	r.from(ctx, &m, out, &resp.Diagnostics)
	if !out.HasSecret {
		m.SecretVersion = types.Int64Null() // the secret is gone: the next plan sends it again
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *oidcResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m oidcModel
	var secret types.String
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret_wo"), &secret)...)
	in, out := m.api(ctx, secret, &resp.Diagnostics), oidc{}
	if !resp.Diagnostics.HasError() {
		r.update(ctx, in, &out, resp.Private, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		r.from(ctx, &m, out, &resp.Diagnostics)
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}
