package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

// planHook runs a function after the plan and before the apply.
type planHook func()

func (h planHook) CheckPlan(context.Context, plancheck.CheckPlanRequest, *plancheck.CheckPlanResponse) {
	h()
}
