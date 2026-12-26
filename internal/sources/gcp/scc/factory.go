package scc

import (
	"context"
	"fmt"
	"regexp"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources"
)

func init() {
	sources.RegisterFactory(SourceID, build, "organization_id", "project_id", "location")
}

// locationPattern is strict because the location becomes part of the host
// that receives the credential.
var locationPattern = regexp.MustCompile(`\A[a-z0-9]+(-[a-z0-9]+)*\z`)

// build constructs the gcp.scc plugin from config. Credentials come from ADC;
// the roles are in docs/reference/sources.md#gcp.
func build(ctx context.Context, env sources.Env) (core.SourcePlugin, error) {
	parent, location, err := parseConfig(env.Config)
	if err != nil {
		return nil, err
	}
	return NewFromGCP(ctx, parent, location)
}

// parseConfig returns the parent every call is addressed to and the location
// of the findings.
func parseConfig(config map[string]any) (parent, location string, err error) {
	orgID := sources.StringOpt(config, "organization_id")
	projectID := sources.StringOpt(config, "project_id")
	if (orgID == "") == (projectID == "") {
		return "", "", fmt.Errorf("scc: set exactly one of organization_id or project_id")
	}
	location = sources.StringOpt(config, "location")
	if location == "" {
		location = locationGlobal
	}
	if !locationPattern.MatchString(location) {
		return "", "", fmt.Errorf("scc: location %q must be a Google Cloud location such as eu (lowercase letters, digits and hyphens)", location)
	}
	if projectID != "" {
		return "projects/" + projectID, location, nil
	}
	return "organizations/" + orgID, location, nil
}
