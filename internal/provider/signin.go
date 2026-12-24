package provider

import (
	"context"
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
	"use the identity provider until it is configured again. Keep a local administrator or an admin token as another way in."

func groupRolesAttribute() schema.Attribute {
	return schema.MapAttribute{Required: true, ElementType: types.StringType,
		MarkdownDescription: "Portal role of each group of the identity provider: `admin`, `policy-editor` or `viewer`. At least one."}
}

// fixedAttribute is a value that the Control Plane chooses once.
func fixedAttribute(text string) schema.Attribute {
	return schema.StringAttribute{Computed: true, MarkdownDescription: text,
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
}

// create refuses to replace a configuration that Terraform does not know.
func (s *signIn) create(ctx context.Context, in, out any, diags *diag.Diagnostics) {
	_, err := s.c.Do(ctx, http.MethodGet, s.path, "", nil, nil)
	switch {
	case err == nil:
		diags.AddError("The tenant already has "+s.kind+" sign-in",
			"Creating this resource would replace it. Import it first, then look at the plan:\n\n  terraform import <address> "+s.c.Tenant())
	case !errors.Is(err, client.ErrNotFound):
		diags.AddError("Cannot read the "+s.kind+" sign-in", err.Error())
	default:
		s.put(ctx, in, out, diags)
	}
}

func (s *signIn) put(ctx context.Context, in, out any, diags *diag.Diagnostics) {
	if _, err := s.c.Do(ctx, http.MethodPut, s.path, "", in, out); err != nil {
		diags.AddError("The "+s.kind+" sign-in was not saved", err.Error())
	}
}

// read reports whether the configuration exists.
func (s *signIn) read(ctx context.Context, out any, diags *diag.Diagnostics) bool {
	_, err := s.c.Do(ctx, http.MethodGet, s.path, "", nil, out)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		diags.AddError("Cannot read the "+s.kind+" sign-in", err.Error())
	}
	return err == nil
}

func (s *signIn) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if _, err := s.c.Do(ctx, http.MethodDelete, s.path, "", nil, nil); err != nil && !errors.Is(err, client.ErrNotFound) {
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
