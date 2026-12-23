package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type retentionResource struct{ configured }

func newRetentionResource() resource.Resource { return &retentionResource{} }

type retentionModel struct {
	ID             types.String `tfsdk:"id"`
	FlowDays       types.Int64  `tfsdk:"flow_days"`
	ExperienceDays types.Int64  `tfsdk:"experience_days"`
}

type retention struct {
	FlowDays       int64 `json:"flowDays"`
	ExperienceDays int64 `json:"experienceDays"`
}

func (r *retentionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_retention"
}

func (r *retentionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "How long the Control Plane keeps the tenant's traffic data. Use at most one per tenant.\n\n" +
			"A shorter time deletes older data for good. Destroying the resource leaves the setting as it is.",
		Attributes: map[string]schema.Attribute{
			"id":              schema.StringAttribute{Computed: true, MarkdownDescription: "The tenant."},
			"flow_days":       schema.Int64Attribute{Required: true, MarkdownDescription: "Days to keep the traffic log. `0` uses the default of the Control Plane."},
			"experience_days": schema.Int64Attribute{Required: true, MarkdownDescription: "Days to keep the experience data. `0` uses the default of the Control Plane."},
		},
	}
}

func (r *retentionResource) set(m *retentionModel, v retention) {
	m.ID, m.FlowDays, m.ExperienceDays = types.StringValue(r.c.Tenant()), types.Int64Value(v.FlowDays), types.Int64Value(v.ExperienceDays)
}

func (r *retentionResource) save(ctx context.Context, m *retentionModel, diags *diag.Diagnostics) {
	var out retention
	in := retention{FlowDays: m.FlowDays.ValueInt64(), ExperienceDays: m.ExperienceDays.ValueInt64()}
	if _, err := r.c.Do(ctx, http.MethodPut, "/retention", "", in, &out); err != nil {
		diags.AddError("The retention was not saved", err.Error())
		return
	}
	r.set(m, out)
}

func (r *retentionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m retentionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if !resp.Diagnostics.HasError() {
		r.save(ctx, &m, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *retentionResource) Read(ctx context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	var out retention
	if _, err := r.c.Do(ctx, http.MethodGet, "/retention", "", nil, &out); err != nil {
		resp.Diagnostics.AddError("Cannot read the retention", err.Error())
		return
	}
	var m retentionModel
	r.set(&m, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *retentionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m retentionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if !resp.Diagnostics.HasError() {
		r.save(ctx, &m, &resp.Diagnostics)
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *retentionResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning("The retention stays as it is", "Terraform no longer manages it. A change could delete data, so nothing was written.")
}

func (r *retentionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != r.c.Tenant() {
		resp.Diagnostics.AddError("Wrong tenant", "The token belongs to the tenant "+r.c.Tenant()+", not to "+req.ID+".")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
