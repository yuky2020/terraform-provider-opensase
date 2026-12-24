package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type samlResource struct{ signIn }

func newSAMLResource() resource.Resource {
	return &samlResource{signIn{kind: "SAML", path: "/saml"}}
}

type samlModel struct {
	ID             types.String `tfsdk:"id"`
	MetadataXML    types.String `tfsdk:"idp_metadata_xml"`
	MetadataURL    types.String `tfsdk:"idp_metadata_url"`
	GroupAttribute types.String `tfsdk:"group_attribute"`
	GroupRoles     types.Map    `tfsdk:"group_roles"`
	IDPEntityID    types.String `tfsdk:"idp_entity_id"`
	EntityID       types.String `tfsdk:"entity_id"`
	ACSURL         types.String `tfsdk:"acs_url"`
	SPMetadataURL  types.String `tfsdk:"metadata_url"`
	SPCertificate  types.String `tfsdk:"sp_certificate"`
}

type saml struct {
	IDPMetadataXML string            `json:"idpMetadataXml,omitempty"`
	IDPMetadataURL string            `json:"idpMetadataUrl,omitempty"`
	GroupAttribute string            `json:"groupAttribute"`
	GroupRoles     map[string]string `json:"groupRoles"`
	IDPEntityID    string            `json:"idpEntityId,omitempty"`
	EntityID       string            `json:"entityId,omitempty"`
	ACSURL         string            `json:"acsUrl,omitempty"`
	MetadataURL    string            `json:"metadataUrl,omitempty"`
	SPCertificate  string            `json:"spCertificate,omitempty"`
}

func (r *samlResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_saml"
}

func (r *samlResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Sign-in with a SAML 2.0 identity provider, for the portal and for enrolling devices. " + signInNotes,
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, MarkdownDescription: "The tenant."},
			"idp_metadata_xml": schema.StringAttribute{Optional: true,
				MarkdownDescription: "Metadata of the identity provider, as XML. Set this or `idp_metadata_url`."},
			"idp_metadata_url": schema.StringAttribute{Optional: true,
				MarkdownDescription: "Public URL from which the Control Plane loads the metadata. Set this or `idp_metadata_xml`."},
			"group_attribute": schema.StringAttribute{Required: true, MarkdownDescription: "Attribute of the assertion that holds the names of the groups."},
			"group_roles":     groupRolesAttribute(),
			"idp_entity_id":   schema.StringAttribute{Computed: true, MarkdownDescription: "Entity ID of the identity provider, from its metadata."},
			"entity_id":       fixedAttribute("Entity ID of OpenSASE, to register at the identity provider."),
			"acs_url":         fixedAttribute("Assertion consumer service URL, to register at the identity provider."),
			"metadata_url":    fixedAttribute("URL of the metadata of OpenSASE."),
			"sp_certificate":  fixedAttribute("Certificate of OpenSASE (PEM). The Control Plane creates the key pair and keeps the key."),
		},
	}
}

func (r *samlResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m samlModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkTrimmed("idp_metadata_url", m.MetadataURL, &resp.Diagnostics)
	checkTrimmed("group_attribute", m.GroupAttribute, &resp.Diagnostics)
	checkGroupRoles(m.GroupRoles, &resp.Diagnostics)
	if !m.MetadataXML.IsUnknown() && !m.MetadataURL.IsUnknown() && m.MetadataXML.IsNull() == m.MetadataURL.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("idp_metadata_xml"), "Metadata of the identity provider",
			"Set exactly one of idp_metadata_xml and idp_metadata_url.")
	}
}

func (m samlModel) api(ctx context.Context, diags *diag.Diagnostics) saml {
	v := saml{IDPMetadataXML: m.MetadataXML.ValueString(), IDPMetadataURL: m.MetadataURL.ValueString(), GroupAttribute: m.GroupAttribute.ValueString()}
	diags.Append(m.GroupRoles.ElementsAs(ctx, &v.GroupRoles, false)...)
	return v
}

func (r *samlResource) from(ctx context.Context, m *samlModel, v saml, diags *diag.Diagnostics) {
	optional := func(s string) types.String {
		if s == "" {
			return types.StringNull()
		}
		return types.StringValue(s)
	}
	// The Control Plane removes spaces around the XML: keep the user's own text.
	if v.IDPMetadataXML == "" || strings.TrimSpace(m.MetadataXML.ValueString()) != v.IDPMetadataXML {
		m.MetadataXML = optional(v.IDPMetadataXML)
	}
	m.ID, m.MetadataURL, m.GroupAttribute = types.StringValue(r.c.Tenant()), optional(v.IDPMetadataURL), types.StringValue(v.GroupAttribute)
	m.IDPEntityID, m.EntityID, m.ACSURL = types.StringValue(v.IDPEntityID), types.StringValue(v.EntityID), types.StringValue(v.ACSURL)
	m.SPMetadataURL, m.SPCertificate = types.StringValue(v.MetadataURL), types.StringValue(v.SPCertificate)
	roles, d := types.MapValueFrom(ctx, types.StringType, v.GroupRoles)
	diags.Append(d...)
	m.GroupRoles = roles
}

func (r *samlResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m samlModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	in, out := m.api(ctx, &resp.Diagnostics), saml{}
	if !resp.Diagnostics.HasError() {
		r.create(ctx, in, &out, resp.Private, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		r.from(ctx, &m, out, &resp.Diagnostics)
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *samlResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m samlModel
	var out saml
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
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *samlResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m samlModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	in, out := m.api(ctx, &resp.Diagnostics), saml{}
	if !resp.Diagnostics.HasError() {
		r.update(ctx, in, &out, resp.Private, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		r.from(ctx, &m, out, &resp.Diagnostics)
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}
