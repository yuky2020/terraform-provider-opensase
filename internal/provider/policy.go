package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"

	"github.com/hashicorp/terraform-plugin-framework-jsontypes/jsontypes"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/yuky2020/terraform-provider-opensase/internal/client"
)

type policyResource struct{ configured }

func newPolicyResource() resource.Resource { return &policyResource{} }

type policyModel struct {
	ID   types.String         `tfsdk:"id"`
	JSON jsontypes.Normalized `tfsdk:"json"`
	ETag types.String         `tfsdk:"etag"`
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The whole policy of the tenant: rules, private apps, DNS, inspection and lists. " +
			"Use at most one per tenant.\n\n" +
			"An apply fails when somebody changed the policy after the plan. " +
			"Destroying the resource **leaves the policy in force** and only forgets it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, MarkdownDescription: "The tenant."},
			"json": schema.StringAttribute{Required: true, CustomType: jsontypes.NormalizedType{},
				MarkdownDescription: "The policy as JSON, in the format of `opensasectl policy set`."},
			"etag": schema.StringAttribute{Computed: true, MarkdownDescription: "Version of the policy on the Control Plane."},
		},
	}
}

// get returns the policy in force and its version.
func (r *policyResource) get(ctx context.Context) (json.RawMessage, string, error) {
	var raw json.RawMessage
	etag, err := r.c.Do(ctx, http.MethodGet, "/policy", "", nil, &raw)
	if err == nil && etag == "" {
		err = errors.New("the Control Plane sent no policy version")
	}
	return raw, etag, err
}

func (r *policyResource) put(ctx context.Context, m *policyModel, ifMatch string, diags *diag.Diagnostics) {
	etag, err := r.c.Do(ctx, http.MethodPut, "/policy", ifMatch, json.RawMessage(m.JSON.ValueString()), nil)
	switch {
	case errors.Is(err, client.ErrChanged):
		diags.AddError("The policy changed after the plan", "Somebody saved the policy meanwhile, for example in the portal. Nothing was written. Run a new plan and look at the difference.")
	case err != nil:
		diags.AddError("The policy was not saved", err.Error())
	default:
		m.ID, m.ETag = types.StringValue(r.c.Tenant()), types.StringValue(etag)
	}
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cur, etag, err := r.get(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the policy", err.Error())
		return
	}
	if !unset(cur) && !sameJSON(cur, []byte(m.JSON.ValueString())) {
		resp.Diagnostics.AddError("The tenant already has a policy",
			"Creating this resource would replace it. Import it first, then look at the plan:\n\n  terraform import <address> "+r.c.Tenant())
		return
	}
	r.put(ctx, &m, etag, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cur, etag, err := r.get(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the policy", err.Error())
		return
	}
	// The same version: keep the user's own text, so that values the Control Plane fills in
	// are not shown as a change.
	if m.ETag.ValueString() != etag {
		m.JSON = jsontypes.NewNormalizedValue(string(cur))
	}
	m.ID, m.ETag = types.StringValue(r.c.Tenant()), types.StringValue(etag)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// ModifyPlan plans no change when only spaces or the order of keys differ.
func (r *policyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || plan.JSON.IsUnknown() {
		return
	}
	if sameJSON([]byte(plan.JSON.ValueString()), []byte(state.JSON.ValueString())) {
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &state)...)
	}
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.put(ctx, &plan, state.ETag.ValueString(), &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *policyResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning("The policy stays in force",
		"Terraform no longer manages the policy, but the Control Plane keeps it. Change it in the portal or with opensasectl.")
}

func (r *policyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != r.c.Tenant() {
		resp.Diagnostics.AddError("Wrong tenant", "The token belongs to the tenant "+r.c.Tenant()+", not to "+req.ID+".")
		return
	}
	cur, _, err := r.get(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the policy", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("json"), jsontypes.NewNormalizedValue(string(cur)))...)
}

func sameJSON(a, b []byte) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// unset reports whether a policy holds nothing but its default action, as in a new tenant.
func unset(raw []byte) bool {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	delete(m, "defaultAction")
	return empty(m)
}

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case float64:
		return v == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		for _, e := range v {
			if !empty(e) {
				return false
			}
		}
		return true
	}
	return false
}
