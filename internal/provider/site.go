package provider

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/yuky2020/terraform-provider-opensase/internal/client"
)

type siteResource struct{ configured }

func newSiteResource() resource.Resource { return &siteResource{} }

type siteModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	Subnets    []string     `tfsdk:"subnets"`
	Mode       types.String `tfsdk:"mode"`
	Connectors []string     `tfsdk:"connectors"`
	Mappings   []mapping    `tfsdk:"mappings"`
	Egress     types.Bool   `tfsdk:"egress"`
}

type mapping struct {
	Subnet   string `tfsdk:"subnet" json:"subnet"`
	MappedTo string `tfsdk:"mapped_to" json:"mappedTo"`
}

// site is the part of the API object that a user configures.
type site struct {
	ID         string    `json:"id,omitempty"`
	Name       string    `json:"name"`
	Subnets    []string  `json:"subnets"`
	Mode       string    `json:"mode"`
	Connectors []string  `json:"connectors,omitempty"`
	Mappings   []mapping `json:"mappings,omitempty"`
	Egress     bool      `json:"egress,omitempty"`
}

func (m siteModel) api() site {
	return site{Name: m.Name.ValueString(), Subnets: m.Subnets, Mode: m.Mode.ValueString(),
		Connectors: m.Connectors, Mappings: m.Mappings, Egress: m.Egress.ValueBool()}
}

// from takes the server's values. An empty list stays as the user wrote it: null or [].
func (m *siteModel) from(s site) {
	m.ID, m.Name, m.Mode, m.Egress = types.StringValue(s.ID), types.StringValue(s.Name), types.StringValue(s.Mode), types.BoolValue(s.Egress)
	m.Subnets = s.Subnets
	if len(s.Connectors) > 0 || len(m.Connectors) > 0 {
		m.Connectors = s.Connectors
	}
	if len(s.Mappings) > 0 || len(m.Mappings) > 0 {
		m.Mappings = s.Mappings
	}
}

func (r *siteResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_site"
}

func (r *siteResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A branch site: the networks behind one or two Branch Connectors.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, MarkdownDescription: "Site ID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name":    schema.StringAttribute{Required: true, MarkdownDescription: "Unique name."},
			"subnets": schema.SetAttribute{Required: true, ElementType: types.StringType, MarkdownDescription: "LAN subnets of the site (CIDR)."},
			"mode":    schema.StringAttribute{Required: true, MarkdownDescription: "`nat` or `routed`."},
			"connectors": schema.ListAttribute{Optional: true, ElementType: types.StringType,
				MarkdownDescription: "Device IDs of the Branch Connectors, at most two."},
			"mappings": schema.ListNestedAttribute{Optional: true,
				MarkdownDescription: "Translate LAN subnets of a `routed` site, so that sites with the same LAN can coexist.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"subnet":    schema.StringAttribute{Required: true, MarkdownDescription: "One of `subnets`."},
					"mapped_to": schema.StringAttribute{Required: true, MarkdownDescription: "Subnet of the same size that the network uses for it."},
				}}},
			"egress": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Let forwarding rules send internet traffic out of this site's line."},
		},
	}
}

// ValidateConfig refuses values that the Control Plane would store in another form.
func (r *siteResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var name types.String
	var subnets types.Set
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("name"), &name)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("subnets"), &subnets)...)
	if n := name.ValueString(); n != strings.TrimSpace(n) {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid name", "The name must not start or end with a space.")
	}
	for _, e := range subnets.Elements() {
		v, ok := e.(types.String)
		if !ok || v.IsNull() || v.IsUnknown() {
			continue
		}
		if p, err := netip.ParsePrefix(v.ValueString()); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("subnets"), "Invalid subnet", err.Error())
		} else if p.Masked().String() != v.ValueString() {
			resp.Diagnostics.AddAttributeError(path.Root("subnets"), "Invalid subnet", v.ValueString()+" has host bits set: write "+p.Masked().String()+".")
		}
	}
}

func (r *siteResource) save(ctx context.Context, method, p string, m *siteModel, diags *diag.Diagnostics) {
	var out site
	if _, err := r.c.Do(ctx, method, p, "", m.api(), &out); err != nil {
		diags.AddError("The site was not saved", err.Error())
		return
	}
	m.from(out)
}

func (r *siteResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m siteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if !resp.Diagnostics.HasError() {
		r.save(ctx, http.MethodPost, "/sites", &m, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *siteResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m siteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out site
	_, err := r.c.Do(ctx, http.MethodGet, "/sites/"+url.PathEscape(m.ID.ValueString()), "", nil, &out)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the site", err.Error())
		return
	}
	m.from(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *siteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m siteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if !resp.Diagnostics.HasError() {
		r.save(ctx, http.MethodPut, "/sites/"+url.PathEscape(m.ID.ValueString()), &m, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *siteResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m siteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, err := r.c.Do(ctx, http.MethodDelete, "/sites/"+url.PathEscape(m.ID.ValueString()), "", nil, nil)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("The site was not deleted", err.Error())
	}
}

func (r *siteResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
