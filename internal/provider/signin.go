package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/yuky2020/terraform-provider-opensase/internal/client"
)

// signIn is what opensase_oidc and opensase_saml have in common: one object per tenant,
// at a fixed path.
type signIn struct {
	configured
	kind, path string
}

const signInNotes = "Use at most one of `opensase_oidc` and `opensase_saml` per tenant, and only one of each. " +
	"The token needs the role `admin`.\n\nDestroying the resource removes the sign-in: administrators and users can no longer " +
	"use the identity provider until it is configured again. Keep a local administrator or an admin token as another way in.\n\n" +
	"With OpenSASE 1.3 or later, an apply fails when somebody changed the sign-in after the plan. An older Control Plane cannot tell, " +
	"and the apply overwrites that change."

func groupRolesAttribute() schema.Attribute {
	return schema.MapAttribute{Required: true, ElementType: types.StringType,
		MarkdownDescription: "Portal role of each group of the identity provider: `admin`, `policy-editor` or `viewer`. At least one."}
}

// fixedAttribute is a value that the Control Plane chooses once.
func fixedAttribute(text string) schema.Attribute {
	return schema.StringAttribute{Computed: true, MarkdownDescription: text,
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
}

// private is the private state of a resource. It holds the version of the configuration that
// the plan was made from, so that an apply does not overwrite a change made after the plan.
type private interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

const etagKey = "etag"

// saveETag stores the version. It is empty with a Control Plane before 1.3, which has none.
func saveETag(ctx context.Context, p private, etag string, diags *diag.Diagnostics) {
	raw, _ := json.Marshal(etag)
	diags.Append(p.SetKey(ctx, etagKey, raw)...)
}

func loadETag(ctx context.Context, p private, diags *diag.Diagnostics) string {
	raw, d := p.GetKey(ctx, etagKey)
	diags.Append(d...)
	var etag string
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &etag); err != nil {
			diags.AddError("Cannot read the private state", err.Error())
		}
	}
	return etag
}

// create refuses to replace a configuration that Terraform does not know.
func (s *signIn) create(ctx context.Context, in, out any, p private, diags *diag.Diagnostics) {
	// The read is for a Control Plane before 1.3, which ignores the condition of Create.
	_, err := s.c.Do(ctx, http.MethodGet, s.path, "", nil, nil)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		diags.AddError("Cannot read the "+s.kind+" sign-in", err.Error())
		return
	}
	exists := err == nil
	var etag string
	if !exists {
		etag, err = s.c.Create(ctx, s.path, in, out)
		exists = errors.Is(err, client.ErrChanged)
	}
	switch {
	case exists:
		diags.AddError("The tenant already has "+s.kind+" sign-in",
			"Creating this resource would replace it. Import it first, then look at the plan:\n\n  terraform import <address> "+s.c.Tenant())
	case err != nil:
		diags.AddError("The "+s.kind+" sign-in was not saved", err.Error())
	default:
		saveETag(ctx, p, etag, diags)
	}
}

// update saves the configuration if it is still the one that the plan was made from.
func (s *signIn) update(ctx context.Context, in, out any, p private, diags *diag.Diagnostics) {
	etag := loadETag(ctx, p, diags)
	if diags.HasError() {
		return
	}
	etag, err := s.c.Do(ctx, http.MethodPut, s.path, etag, in, out)
	switch {
	case errors.Is(err, client.ErrChanged):
		s.changed(diags)
	case err != nil:
		diags.AddError("The "+s.kind+" sign-in was not saved", err.Error())
	default:
		saveETag(ctx, p, etag, diags)
	}
}

func (s *signIn) changed(diags *diag.Diagnostics) {
	diags.AddError("The "+s.kind+" sign-in changed after the plan",
		"Somebody changed it on the Control Plane. Nothing was changed. Run a new plan and look at the difference.")
}

// read reports whether the configuration exists.
func (s *signIn) read(ctx context.Context, out any, p private, diags *diag.Diagnostics) bool {
	etag, err := s.c.Do(ctx, http.MethodGet, s.path, "", nil, out)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		diags.AddError("Cannot read the "+s.kind+" sign-in", err.Error())
	}
	if err != nil {
		return false
	}
	saveETag(ctx, p, etag, diags)
	return true
}

func (s *signIn) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	etag := loadETag(ctx, req.Private, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	_, err := s.c.Do(ctx, http.MethodDelete, s.path, etag, nil, nil)
	switch {
	case errors.Is(err, client.ErrChanged):
		s.changed(&resp.Diagnostics)
	case err != nil && !errors.Is(err, client.ErrNotFound):
		resp.Diagnostics.AddError("The "+s.kind+" sign-in was not removed", err.Error())
	}
}

func (s *signIn) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != s.c.Tenant() {
		resp.Diagnostics.AddError("Wrong tenant", "The token belongs to the tenant "+s.c.Tenant()+", not to "+req.ID+".")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func checkGroupRoles(m types.Map, diags *diag.Diagnostics) {
	if m.IsNull() || m.IsUnknown() {
		return
	}
	p := path.Root("group_roles")
	if len(m.Elements()) == 0 {
		diags.AddAttributeError(p, "No group", "Name at least one group.")
	}
	for group, v := range m.Elements() {
		if strings.TrimSpace(group) == "" {
			diags.AddAttributeError(p, "Invalid group", "The name of a group cannot be empty.")
		}
		if role, ok := v.(types.String); ok && !role.IsUnknown() &&
			!slices.Contains([]string{"admin", "policy-editor", "viewer"}, role.ValueString()) {
			diags.AddAttributeError(p.AtMapKey(group), "Invalid role", "The role must be admin, policy-editor or viewer.")
		}
	}
}

// checkTrimmed refuses text that the Control Plane would store in another form.
func checkTrimmed(name string, v types.String, diags *diag.Diagnostics) {
	if v.IsNull() || v.IsUnknown() {
		return
	}
	if s := v.ValueString(); s == "" || s != strings.TrimSpace(s) {
		diags.AddAttributeError(path.Root(name), "Invalid value", "The value must not be empty, nor start or end with a space.")
	}
}
