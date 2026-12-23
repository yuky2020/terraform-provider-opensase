//go:generate go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0 generate --provider-name opensase

// Command terraform-provider-opensase manages an OpenSASE tenant with Terraform or OpenTofu.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/yuky2020/terraform-provider-opensase/internal/provider"
)

var version = "dev" // set by the release build

func main() {
	debug := flag.Bool("debug", false, "run with support for debuggers")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/yuky2020/opensase",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
