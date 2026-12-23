package provider

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/yuky2020/terraform-provider-opensase/internal/client"
)

// data is a read-only view: a name, a schema and a function that fills the model.
type data[M any] struct {
	c      *client.Client
	name   string
	schema schema.Schema
	read   func(ctx context.Context, c *client.Client, m *M, diags *diag.Diagnostics)
}

func (d *data[M]) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + d.name
}

func (d *data[M]) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = d.schema
}

func (d *data[M]) Configure(_ context.Context, req datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	d.c, _ = req.ProviderData.(*client.Client)
}

func (d *data[M]) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m M
	d.read(ctx, d.c, &m, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

type policyDataModel struct {
	JSON types.String `tfsdk:"json"`
	ETag types.String `tfsdk:"etag"`
}

func newPolicyData() datasource.DataSource {
	return &data[policyDataModel]{name: "policy",
		schema: schema.Schema{MarkdownDescription: "The policy in force.", Attributes: map[string]schema.Attribute{
			"json": schema.StringAttribute{Computed: true, MarkdownDescription: "The policy as JSON. Read it with `jsondecode`."},
			"etag": schema.StringAttribute{Computed: true, MarkdownDescription: "Version of the policy."},
		}},
		read: func(ctx context.Context, c *client.Client, m *policyDataModel, diags *diag.Diagnostics) {
			var raw json.RawMessage
			etag, err := c.Do(ctx, http.MethodGet, "/policy", "", nil, &raw)
			if err != nil {
				diags.AddError("Cannot read the policy", err.Error())
				return
			}
			m.JSON, m.ETag = types.StringValue(string(raw)), types.StringValue(etag)
		}}
}

type sitesDataModel struct {
	Sites []siteData `tfsdk:"sites"`
}

type siteData struct {
	ID      string   `tfsdk:"id" json:"id"`
	Name    string   `tfsdk:"name" json:"name"`
	Mode    string   `tfsdk:"mode" json:"mode"`
	Subnets []string `tfsdk:"subnets" json:"subnets"`
}

func newSitesData() datasource.DataSource {
	return &data[sitesDataModel]{name: "sites",
		schema: schema.Schema{MarkdownDescription: "All branch sites of the tenant.", Attributes: map[string]schema.Attribute{
			"sites": schema.ListNestedAttribute{Computed: true, MarkdownDescription: "The sites.", NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
				"id":      schema.StringAttribute{Computed: true, MarkdownDescription: "Site ID."},
				"name":    schema.StringAttribute{Computed: true, MarkdownDescription: "Name."},
				"mode":    schema.StringAttribute{Computed: true, MarkdownDescription: "`nat` or `routed`."},
				"subnets": schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "LAN subnets."},
			}}},
		}},
		read: func(ctx context.Context, c *client.Client, m *sitesDataModel, diags *diag.Diagnostics) {
			if _, err := c.Do(ctx, http.MethodGet, "/sites", "", nil, &m.Sites); err != nil {
				diags.AddError("Cannot read the sites", err.Error())
			}
		}}
}

type connectorsDataModel struct {
	Connectors []connectorData `tfsdk:"connectors"`
}

type connectorData struct {
	ID      string `tfsdk:"id" json:"id"`
	Name    string `tfsdk:"name" json:"name"`
	Group   string `tfsdk:"group" json:"group"`
	Revoked bool   `tfsdk:"revoked" json:"revoked"`
}

func newConnectorsData() datasource.DataSource {
	return &data[connectorsDataModel]{name: "connectors",
		schema: schema.Schema{MarkdownDescription: "All Connectors of the tenant.", Attributes: map[string]schema.Attribute{
			"connectors": schema.ListNestedAttribute{Computed: true, MarkdownDescription: "The Connectors.", NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
				"id":      schema.StringAttribute{Computed: true, MarkdownDescription: "Connector ID."},
				"name":    schema.StringAttribute{Computed: true, MarkdownDescription: "Name."},
				"group":   schema.StringAttribute{Computed: true, MarkdownDescription: "Connector group, as used in private apps and DNS zones."},
				"revoked": schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether it was revoked."},
			}}},
		}},
		read: func(ctx context.Context, c *client.Client, m *connectorsDataModel, diags *diag.Diagnostics) {
			if _, err := c.Do(ctx, http.MethodGet, "/connectors", "", nil, &m.Connectors); err != nil {
				diags.AddError("Cannot read the Connectors", err.Error())
			}
		}}
}
