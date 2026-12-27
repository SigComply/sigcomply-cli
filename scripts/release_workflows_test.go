package scripts_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// releaseRefGuard is the condition every privileged release job carries,
// so a release is cut only from main, or from an existing v* tag (the
// documented re-release path in release.yml). A workflow_dispatch from any
// other branch skips the release.
const releaseRefGuard = "(github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v'))"

// The workflow files a release involves are found by what they do, not by
// name, so a new release workflow is held to the same rules.
const (
	promoteWorkflow  = "./.github/workflows/release-promote.yml"
	pipelineWorkflow = "./.github/workflows/auto-release-pipeline.yml"
	publishScript    = "scripts/publish-release.sh"
)

type workflowFile struct {
	On   yaml.Node              `yaml:"on"`
	Jobs map[string]workflowJob `yaml:"jobs"`
}

// reusableOnly reports whether the workflow runs only when another
// workflow calls it. Its jobs run with the caller's ref, and the calling
// job is held to the ref guard, so they are not checked on their own.
func (w *workflowFile) reusableOnly() bool {
	const call = "workflow_call"
	switch w.On.Kind {
	case yaml.ScalarNode:
		return w.On.Value == call
	case yaml.MappingNode:
		return len(w.On.Content) == 2 && w.On.Content[0].Value == call
	case yaml.SequenceNode:
		return len(w.On.Content) == 1 && w.On.Content[0].Value == call
	}
	return false
}

type workflowJob struct {
	If          string            `yaml:"if"`
	RunsOn      string            `yaml:"runs-on"`
	Needs       stringList        `yaml:"needs"`
	Uses        string            `yaml:"uses"`
	With        map[string]string `yaml:"with"`
	Environment environment       `yaml:"environment"`
	Permissions map[string]string `yaml:"permissions"`
	Steps       []workflowStep    `yaml:"steps"`
	Timeout     int               `yaml:"timeout-minutes"`
}

// environment accepts `environment: name` and `environment: {name: ...}`.
type environment string

func (e *environment) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*e = environment(n.Value)
		return nil
	}
	var m struct {
		Name string `yaml:"name"`
	}
	if err := n.Decode(&m); err != nil {
		return err
	}
	*e = environment(m.Name)
	return nil
}

type workflowStep struct {
	Name  string            `yaml:"name"`
	If    string            `yaml:"if"`
	With  map[string]string `yaml:"with"`
	Run   string            `yaml:"run"`
	Shell string            `yaml:"shell"`
	Uses  string            `yaml:"uses"`
	Env   map[string]string `yaml:"env"`
}

// releaseActions are third-party actions that create or publish a
// GitHub release.
var releaseActions = []string{"goreleaser/goreleaser-action", "softprops/action-gh-release", "ncipollo/release-action", "actions/create-release"}

// stringList accepts `needs: a` and `needs: [a, b]`.
type stringList []string

func (s *stringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = []string{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

func loadWorkflows(t *testing.T) map[string]workflowFile {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no workflow files found")
	}
	out := map[string]workflowFile{}
	for _, p := range paths {
		data, err := os.ReadFile(p) //nolint:gosec // #nosec G304 -- repository workflow files
		if err != nil {
			t.Fatal(err)
		}
		var wf workflowFile
		if err := yaml.Unmarshal(data, &wf); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		out[filepath.Base(p)] = wf
	}
	return out
}

// publishes: the job can create, edit or publish a release: it runs the
// publish script or `gh release`, uses a release action, or can write
// repository contents (tags and releases).
func (j *workflowJob) publishes() bool {
	if j.Permissions["contents"] == permWrite {
		return true
	}
	for _, s := range j.Steps {
		if strings.Contains(s.Run, publishScript) || strings.Contains(s.Run, "gh release") {
			return true
		}
		for _, a := range releaseActions {
			if strings.HasPrefix(s.Uses, a+"@") {
				return true
			}
		}
	}
	return false
}

// guarded reports whether cond is the ref guard, alone or joined to more
// conditions with a top-level "&&". A top-level "||" next to it would let
// the job run from any ref.
func guarded(cond string) bool {
	cond = strings.TrimSpace(cond)
	if cond == releaseRefGuard {
		return true
	}
	var rest string
	switch {
	case strings.HasSuffix(cond, " && "+releaseRefGuard):
		rest = strings.TrimSuffix(cond, " && "+releaseRefGuard)
	case strings.HasPrefix(cond, releaseRefGuard+" && "):
		rest = strings.TrimPrefix(cond, releaseRefGuard+" && ")
	default:
		return false
	}
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth--
		case '|':
			if depth == 0 && i+1 < len(rest) && rest[i+1] == '|' {
				return false
			}
		}
	}
	return depth == 0
}

// privileged: the job can push a tag, publish or promote a release, or
// sign provenance, directly or through a reusable workflow.
func (j *workflowJob) privileged() bool {
	if j.Uses == promoteWorkflow || j.Uses == pipelineWorkflow || j.publishes() {
		return true
	}
	for _, scope := range []string{"contents", "id-token", "attestations"} {
		if j.Permissions[scope] == permWrite {
			return true
		}
	}
	return false
}

// releaseWorkflows are the files that publish, promote or call the
// release pipeline.
func releaseWorkflows(t *testing.T, all map[string]workflowFile) []string {
	t.Helper()
	var names []string
	for name := range all {
		wf := all[name]
		if wf.reusableOnly() && name != filepath.Base(pipelineWorkflow) {
			continue
		}
		for id := range wf.Jobs {
			j := wf.Jobs[id]
			if j.Uses == promoteWorkflow || j.Uses == pipelineWorkflow || j.publishes() {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	// The two entry points and the pipeline must be found, or the rule
	// below checks nothing.
	for _, want := range []string{"release.yml", "auto-release.yml", "auto-release-pipeline.yml"} {
		if !contains(names, want) {
			t.Fatalf("release workflows found: %v; %s is missing (did the detection rules drift?)", names, want)
		}
	}
	return names
}

func TestGuarded(t *testing.T) {
	for cond, want := range map[string]bool{
		releaseRefGuard:                           true,
		"a == 'b' && " + releaseRefGuard:          true,
		releaseRefGuard + " && !contains(x, '-')": true,
		"(a || b) && " + releaseRefGuard:          true,
		"always() || " + releaseRefGuard:          false,
		"a || b && " + releaseRefGuard:            false,
		"x == '" + releaseRefGuard + "'":          false,
		"":                                        false,
		"github.ref == 'refs/heads/main'":         false,
	} {
		if got := guarded(cond); got != want {
			t.Errorf("guarded(%q) = %v; want %v", cond, got, want)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestReleaseWorkflows_PrivilegedJobsRunOnlyFromMainOrTags pins CICD-6:
// a workflow_dispatch of a release workflow from a feature branch must not
// build, sign, tag, publish or promote that branch's code.
func TestReleaseWorkflows_PrivilegedJobsRunOnlyFromMainOrTags(t *testing.T) {
	all := loadWorkflows(t)
	for _, name := range releaseWorkflows(t, all) {
		for id, j := range all[name].Jobs {
			if !j.privileged() {
				continue
			}
			if !guarded(j.If) {
				t.Errorf("%s: job %q can release but its `if` is not the ref guard %s, alone or joined with && (got %q)",
					name, id, releaseRefGuard, j.If)
			}
		}
	}
}

// TestReleaseWorkflows_PromoteNeedsVerifiedInstall pins CICD-6: a release
// is promoted to latest only after install.sh installed it with build
// provenance required, in the same run.
func TestReleaseWorkflows_PromoteNeedsVerifiedInstall(t *testing.T) {
	all := loadWorkflows(t)
	promoters := 0
	for name, wf := range all {
		for id, j := range wf.Jobs {
			if j.Uses != promoteWorkflow {
				continue
			}
			promoters++
			verified := false
			for _, need := range j.Needs {
				if dep, ok := wf.Jobs[need]; ok && installsWithProvenance(&dep) {
					verified = true
				}
			}
			if !verified {
				t.Errorf("%s: job %q promotes a release but none of its needs %v runs scripts/install.sh with SIGCOMPLY_REQUIRE_PROVENANCE=1",
					name, id, j.Needs)
			}
		}
	}
	// release.yml and auto-release-pipeline.yml both promote.
	if promoters < 2 {
		t.Fatalf("found %d jobs calling %s; want at least 2", promoters, promoteWorkflow)
	}
}

func installsWithProvenance(j *workflowJob) bool {
	for _, s := range j.Steps {
		if strings.Contains(s.Run, "scripts/install.sh") && s.Env["SIGCOMPLY_REQUIRE_PROVENANCE"] == "1" {
			return true
		}
	}
	return false
}

const (
	permWrite       = "write"
	liveWorkflow    = "live-e2e.yml"
	liveEnvironment = "live-e2e"
)

// TestLiveE2E_CloudCredentialsStayInTheProtectedEnvironment pins the
// live tier's trust boundary. The cloud roles trust only this repository's
// live-e2e environment, which allows only main and v* tags; a job that
// mints an OIDC token outside it, or a trigger that runs it on a pull
// request, would hand a fork the fixture accounts.
func TestLiveE2E_CloudCredentialsStayInTheProtectedEnvironment(t *testing.T) {
	all := loadWorkflows(t)
	live, ok := all[liveWorkflow]
	if !ok {
		t.Fatalf("%s not found", liveWorkflow)
	}
	if triggers := triggerNames(&live); strings.Join(triggers, ",") != "workflow_call,workflow_dispatch" {
		t.Errorf("%s triggers = %v; want only workflow_call and workflow_dispatch", liveWorkflow, triggers)
	}

	envJobs := 0
	for id, j := range live.Jobs {
		oidc := j.Permissions["id-token"] == permWrite
		inEnv := j.Environment == liveEnvironment
		if oidc && !inEnv {
			t.Errorf("%s: job %q can mint an OIDC token but does not run in the %s environment", liveWorkflow, id, liveEnvironment)
		}
		if inEnv && !guarded(j.If) {
			t.Errorf("%s: job %q runs in the %s environment without the ref guard %s (got %q)", liveWorkflow, id, liveEnvironment, releaseRefGuard, j.If)
		}
		if inEnv {
			envJobs++
			if !runsLiveTestRequired(&j) {
				t.Errorf("%s: job %q has no step running scripts/run-live-tests.sh '^TestLiveE2E_...' with LIVE_E2E_REQUIRED=1 and SIGCOMPLY_E2E_BINARY; a skipped test would pass the gate",
					liveWorkflow, id)
			}
		}
	}
	// aws, gcp, azure, saas.
	if envJobs < 4 {
		t.Errorf("%s: %d jobs run in the %s environment; want the four provider jobs", liveWorkflow, envJobs, liveEnvironment)
	}

	for name, wf := range all {
		for id, j := range wf.Jobs {
			if j.Environment == liveEnvironment && name != liveWorkflow {
				t.Errorf("%s: job %q uses the %s environment; only %s may", name, id, liveEnvironment, liveWorkflow)
			}
		}
	}
}

// TestLiveE2E_DispatchFromOtherRefFails: a dispatch from another branch
// skips every guarded job, so resolve must fail it; otherwise the run is
// green with nothing tested, and the setup steps read a green dispatch as
// the signal to turn the gate on.
func TestLiveE2E_DispatchFromOtherRefFails(t *testing.T) {
	live := loadWorkflows(t)[liveWorkflow]
	if r, ok := live.Jobs["resolve"]; !ok || !refusesOtherRefs(&r) {
		t.Errorf("%s: the resolve job does not fail a run from a ref other than main or a v* tag", liveWorkflow)
	}
}

// refusesOtherRefs: a step fails the job unless GITHUB_REF is main or a v*
// tag.
func refusesOtherRefs(j *workflowJob) bool {
	for _, st := range j.Steps {
		if strings.Contains(st.Run, "refs/heads/main|refs/tags/v*)") && strings.Contains(st.Run, "exit 1") {
			return true
		}
	}
	return false
}

// runsLiveTestRequired: the job runs a TestLiveE2E_ test with skips turned
// into failures and against the installed binary, not one built from source.
func runsLiveTestRequired(j *workflowJob) bool {
	for _, st := range j.Steps {
		if strings.Contains(st.Run, "scripts/run-live-tests.sh '^TestLiveE2E_") &&
			st.Env["LIVE_E2E_REQUIRED"] == "1" && st.Env["SIGCOMPLY_E2E_BINARY"] != "" {
			return true
		}
	}
	return false
}

// triggerNames returns the workflow's `on:` event names, sorted.
func triggerNames(w *workflowFile) []string {
	var names []string
	if w.On.Kind == yaml.MappingNode {
		for i := 0; i < len(w.On.Content); i += 2 {
			names = append(names, w.On.Content[i].Value)
		}
	}
	sort.Strings(names)
	return names
}

// TestReleasePromote_PromoteWaitsForTheLiveTier pins that a release with
// LIVE_E2E on is promoted only after the live tier passed for its tag, and
// that the tier being off (skipped) is the only other way through.
func TestReleasePromote_PromoteWaitsForTheLiveTier(t *testing.T) {
	all := loadWorkflows(t)
	rp := all[filepath.Base(promoteWorkflow)]
	live, ok := rp.Jobs["live-e2e"]
	if !ok {
		t.Fatal("release-promote.yml has no live-e2e job")
	}
	if live.Uses != "./.github/workflows/"+liveWorkflow || live.If != "vars.LIVE_E2E == 'on'" || live.With["tag"] != "${{ inputs.tag }}" {
		t.Errorf("live-e2e job = uses %q, if %q, tag %q; want %s on vars.LIVE_E2E == 'on' for inputs.tag",
			live.Uses, live.If, live.With["tag"], liveWorkflow)
	}
	if live.Permissions["id-token"] != permWrite {
		t.Error("live-e2e job does not grant id-token: write; the called jobs cannot get cloud credentials")
	}

	promote := rp.Jobs["promote"]
	if !contains(promote.Needs, "live-e2e") || !contains(promote.Needs, "e2e-gate") {
		t.Errorf("promote needs %v; want both e2e-gate and live-e2e", promote.Needs)
	}
	cond := strings.Join(strings.Fields(promote.If), " ")
	for _, want := range []string{
		"(needs.e2e-gate.result == 'success' || (vars.RELEASE_GATE != 'on' && needs.e2e-gate.result == 'skipped'))",
		"(needs.live-e2e.result == 'success' || (vars.LIVE_E2E != 'on' && needs.live-e2e.result == 'skipped'))",
	} {
		if !strings.Contains(cond, want) {
			t.Errorf("promote `if` = %q; want it to require %s", cond, want)
		}
	}
	if strings.Contains(cond, "always()") {
		t.Errorf("promote `if` = %q; always() would promote after a canceled gate", cond)
	}
}

// TestReleaseWorkflows_PromoteCallersGrantOIDC: a called workflow's job
// gets no permission its caller did not grant, so every job calling
// release-promote.yml must grant id-token: write for the live tier.
func TestReleaseWorkflows_PromoteCallersGrantOIDC(t *testing.T) {
	all := loadWorkflows(t)
	for name, wf := range all {
		for id, j := range wf.Jobs {
			if j.Uses == promoteWorkflow && j.Permissions["id-token"] != permWrite {
				t.Errorf("%s: job %q calls %s without id-token: write", name, id, promoteWorkflow)
			}
		}
	}
}

// TestLiveE2E_IdentifiersAreSecrets: GitHub prints a step's `with:` and
// `env:` values in the public log and masks only secrets, so every account
// identifier the live tier reads (role ARN, project, subscription, bucket,
// e-mail) must come from secrets. Only these non-identifying switches may
// be variables.
func TestLiveE2E_IdentifiersAreSecrets(t *testing.T) {
	// The live workflow and the two that call it; RELEASE_GATE is the E2E
	// gate's switch.
	allowed := map[string]bool{
		"LIVE_E2E": true, "LIVE_E2E_AWS_REGION": true, "LIVE_E2E_AWS_INSPECTOR": true, "RELEASE_GATE": true,
		"LIVE_E2E_AZURE": true, "LIVE_E2E_SAAS": true, "LIVE_E2E_ENTRA": true, "LIVE_E2E_NIGHTLY": true,
		"LIVE_E2E_GCP_SCC": true,
	}
	for _, name := range []string{liveWorkflow, "live-e2e-nightly.yml", filepath.Base(promoteWorkflow)} {
		data, err := os.ReadFile(filepath.Join("..", ".github", "workflows", name)) //nolint:gosec // #nosec G304 -- repository workflow files
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`vars\.([A-Z0-9_]+)`).FindAllStringSubmatch(string(data), -1) {
			if !allowed[m[1]] {
				t.Errorf("%s reads vars.%s; store it as a live-e2e environment secret, the log prints variables", name, m[1])
			}
		}
	}
}

// liveProviderSwitches maps each live-e2e.yml provider job that can be
// switched off to its repository variable. aws and gcp have no switch:
// their fixture accounts exist, and a live run that skips every cloud
// would test nothing.
var liveProviderSwitches = map[string]string{
	"azure": "LIVE_E2E_AZURE",
	"saas":  "LIVE_E2E_SAAS",
}

// liveSourceSwitches maps a source that can be dropped from inside a live
// job to its repository variable and the job that reads it. The job still
// runs; the test leaves the source out (cmd/sigcomply/live_e2e_test.go).
// azure.entra needs an Entra ID P1/P2 license to read users, which the
// fixture tenant does not have.
var liveSourceSwitches = map[string]struct{ job, variable string }{
	"azure.entra": {job: "saas", variable: "LIVE_E2E_ENTRA"},
}

// TestLiveE2E_SourceSwitchesReachTheTest: a source switch is read by the
// Go test, so the job's test step must pass the variable through as an
// env var of the same name.
func TestLiveE2E_SourceSwitchesReachTheTest(t *testing.T) {
	live := loadWorkflows(t)[liveWorkflow]
	for src, sw := range liveSourceSwitches {
		j, ok := live.Jobs[sw.job]
		if !ok {
			t.Errorf("%s has no %s job", liveWorkflow, sw.job)
			continue
		}
		found := false
		for _, s := range j.Steps {
			if s.Env[sw.variable] == "${{ vars."+sw.variable+" }}" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: job %q passes no env %s: ${{ vars.%s }}, so %s cannot be switched off", liveWorkflow, sw.job, sw.variable, sw.variable, src)
		}
	}
}

// TestLiveE2E_ProviderSwitches pins the per-provider off switches. A job
// runs unless its variable is exactly 'off', so an unset variable keeps
// the provider tested. aws and gcp always run.
func TestLiveE2E_ProviderSwitches(t *testing.T) {
	live := loadWorkflows(t)[liveWorkflow]
	for id, v := range liveProviderSwitches {
		j, ok := live.Jobs[id]
		if !ok {
			t.Errorf("%s has no %s job", liveWorkflow, id)
			continue
		}
		want := releaseRefGuard + " && vars." + v + " != 'off'"
		if strings.TrimSpace(j.If) != want {
			t.Errorf("%s: job %q `if` = %q; want %q", liveWorkflow, id, j.If, want)
		}
	}
	for _, id := range []string{"aws", "gcp"} {
		j, ok := live.Jobs[id]
		if !ok {
			t.Errorf("%s has no %s job", liveWorkflow, id)
			continue
		}
		if strings.TrimSpace(j.If) != releaseRefGuard {
			t.Errorf("%s: job %q `if` = %q; want only the ref guard, %s has no off switch", liveWorkflow, id, j.If, id)
		}
	}
}

// TestReleasePromote_WarnsWhenAProviderIsOff: a provider switched off is
// skipped inside the called workflow, which still succeeds, so promote
// must say in the run which provider the release was not live-tested on.
func TestReleasePromote_WarnsWhenAProviderIsOff(t *testing.T) {
	promote := loadWorkflows(t)[filepath.Base(promoteWorkflow)].Jobs["promote"]
	switches := make([]string, 0, len(liveProviderSwitches)+len(liveSourceSwitches))
	for _, v := range liveProviderSwitches {
		switches = append(switches, v)
	}
	for _, sw := range liveSourceSwitches {
		switches = append(switches, sw.variable)
	}
	for _, v := range switches {
		found := false
		for _, s := range promote.Steps {
			if !strings.Contains(s.Run, "::warning::") {
				continue
			}
			for name, val := range s.Env {
				// Lowercased: Actions compares `!= 'off'` case-insensitively,
				// so OFF skips the job and must warn too.
				if val == "${{ vars."+v+" }}" && strings.Contains(s.Run, "\"${"+name+",,}\" = off") {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("promote has no step that warns when %s is 'off'", v)
		}
	}
}

// TestLiveE2E_NightlyFollowsTheSwitch: the nightly run costs money on
// every provider, so it runs only when both LIVE_E2E and LIVE_E2E_NIGHTLY
// are 'on'; unset means off. It would otherwise also turn red every night
// while the accounts are not set up or a vendor is down.
func TestLiveE2E_NightlyFollowsTheSwitch(t *testing.T) {
	all := loadWorkflows(t)
	nightly, ok := all["live-e2e-nightly.yml"]
	if !ok {
		t.Fatal("live-e2e-nightly.yml not found")
	}
	calls := 0
	for id, j := range nightly.Jobs {
		if j.Uses != "./.github/workflows/"+liveWorkflow {
			continue
		}
		calls++
		if j.If != "vars.LIVE_E2E == 'on' && vars.LIVE_E2E_NIGHTLY == 'on'" {
			t.Errorf("live-e2e-nightly.yml: job %q calls %s with `if` %q; want vars.LIVE_E2E == 'on' && vars.LIVE_E2E_NIGHTLY == 'on'", id, liveWorkflow, j.If)
		}
	}
	if calls != 1 {
		t.Errorf("live-e2e-nightly.yml calls %s from %d jobs; want 1", liveWorkflow, calls)
	}
}

// TestWorkflows_AlertByFailingNotByIssue: a scheduled check reports a
// problem with a red run. No workflow may open or comment on a GitHub issue
// for it: the issues are public, pile up, and never close themselves.
func TestWorkflows_AlertByFailingNotByIssue(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.y*ml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no workflow files found")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // G304: a workflow file of this repo
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"issues: write", "issues.create(", "gh issue "} {
			if strings.Contains(string(raw), banned) {
				t.Errorf("%s contains %q; alert with a failed job instead of an issue", filepath.Base(f), banned)
			}
		}
	}
}

// TestContractDrift_DriftFailsTheRun: the drift script's exit code (1
// breaking drift, 2 fetch failure) is the only alert, so its step must not
// swallow it.
func TestContractDrift_DriftFailsTheRun(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "contract-drift.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "continue-on-error") {
		t.Error("contract-drift.yml uses continue-on-error; drift would leave the run green")
	}
	all := loadWorkflows(t)
	found := false
	for _, j := range all["contract-drift.yml"].Jobs {
		for _, s := range j.Steps {
			if !strings.Contains(s.Run, "contracts-diff.sh") {
				continue
			}
			found = true
			if strings.TrimSpace(s.Run) != "./scripts/contracts-diff.sh" {
				t.Errorf("step %q must run only ./scripts/contracts-diff.sh, so its exit code decides the run; got:\n%s", s.Name, s.Run)
			}
		}
	}
	if !found {
		t.Error("contract-drift.yml never runs scripts/contracts-diff.sh")
	}
}

// TestReleasePromote_GateDispatchNamesTheRef: `gh workflow run` without
// --ref asks the API for the target repo's default branch, which the
// fine-grained E2E_GATE_TOKEN (Actions read/write only) may not read, so
// the v1.1.4 gate failed before it dispatched anything. Every dispatch
// names the branch.
func TestReleasePromote_GateDispatchNamesTheRef(t *testing.T) {
	all := loadWorkflows(t)
	dispatches := 0
	for id, j := range all[filepath.Base(promoteWorkflow)].Jobs {
		for _, s := range j.Steps {
			for _, cmd := range strings.Split(strings.ReplaceAll(s.Run, "\\\n", " "), "\n") {
				if !strings.Contains(cmd, "gh workflow run") {
					continue
				}
				dispatches++
				if !strings.Contains(cmd, "--ref main") {
					t.Errorf("job %q dispatches without --ref main: %s", id, strings.TrimSpace(cmd))
				}
			}
		}
	}
	if dispatches == 0 {
		t.Fatal("release-promote.yml dispatches no workflow; did the gate job move?")
	}
}

// windowsVerifyJob is the install check on a Windows runner each release
// workflow runs next to the Linux and macOS one.
const windowsVerifyJob = "verify-windows"

// TestReleaseWorkflows_WindowsInstallIsASignalNotAGate: both release
// workflows install the release on windows-latest through install.sh in
// Git Bash, with provenance required, as docs/guides/install.md tells
// Windows users to. No job needs it, so a Windows-only failure turns the
// run red without holding back the promotion that Linux and macOS
// verified.
func TestReleaseWorkflows_WindowsInstallIsASignalNotAGate(t *testing.T) {
	all := loadWorkflows(t)
	for _, name := range []string{"release.yml", "auto-release-pipeline.yml"} {
		wf := all[name]
		j, ok := wf.Jobs[windowsVerifyJob]
		if !ok {
			t.Errorf("%s has no %s job", name, windowsVerifyJob)
			continue
		}
		if j.RunsOn != "windows-latest" {
			t.Errorf("%s: %s runs on %q; want windows-latest", name, windowsVerifyJob, j.RunsOn)
		}
		if !installsWithProvenance(&j) {
			t.Errorf("%s: %s does not run scripts/install.sh with SIGCOMPLY_REQUIRE_PROVENANCE=1", name, windowsVerifyJob)
		}
		verifiesVersion := false
		for _, s := range j.Steps {
			if s.Run == "" {
				continue
			}
			if s.Shell != "bash" {
				t.Errorf("%s: %s has a run step with shell %q; want bash (Git Bash, the documented Windows install)", name, windowsVerifyJob, s.Shell)
			}
			if strings.Contains(s.Run, "sigcomply version") {
				verifiesVersion = true
			}
		}
		if !verifiesVersion {
			t.Errorf("%s: %s never runs `sigcomply version`", name, windowsVerifyJob)
		}
		if verify, ok := wf.Jobs["verify"]; ok && j.If != verify.If {
			t.Errorf("%s: %s `if` = %q; want the verify job's %q", name, windowsVerifyJob, j.If, verify.If)
		}
		for id := range wf.Jobs {
			if contains(wf.Jobs[id].Needs, windowsVerifyJob) {
				t.Errorf("%s: job %q needs %s; the Windows check must not gate anything", name, id, windowsVerifyJob)
			}
		}
	}
}

// TestLiveE2E_SecretsReachTheLiveTier: a reusable workflow's job sees a
// secret, an environment secret included, only when every caller on the
// path to it passes it on; otherwise the secret is an empty string and no
// step says so (GitHub docs, "Reuse workflows"). live-e2e.yml reads its
// credentials from the live-e2e environment, so each job that calls a
// workflow on the path from a trigger to live-e2e.yml uses
// `secrets: inherit`. Naming each secret instead would have to repeat every
// live-e2e secret at every level of the chain.
func TestLiveE2E_SecretsReachTheLiveTier(t *testing.T) {
	path := map[string]bool{
		"./.github/workflows/auto-release-pipeline.yml": true,
		promoteWorkflow:                       true,
		"./.github/workflows/" + liveWorkflow: true,
	}
	paths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	for _, p := range paths {
		raw, err := os.ReadFile(p) //nolint:gosec // #nosec G304 -- repository workflow files
		if err != nil {
			t.Fatal(err)
		}
		var wf struct {
			Jobs map[string]struct {
				Uses    string    `yaml:"uses"`
				Secrets yaml.Node `yaml:"secrets"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for id, j := range wf.Jobs {
			if !path[j.Uses] {
				continue
			}
			calls[j.Uses]++
			if j.Secrets.Kind != yaml.ScalarNode || j.Secrets.Value != "inherit" {
				t.Errorf("%s: job %q calls %s without `secrets: inherit`; the live-e2e environment secrets would be empty there",
					filepath.Base(p), id, j.Uses)
			}
		}
	}
	for w := range path {
		if calls[w] == 0 {
			t.Errorf("no workflow calls %s; did the release chain change?", w)
		}
	}
}

// The cassette refresh (docs/claude/cassette-refresh.md) creates billable
// cloud resources and pushes recordings of real accounts to a public
// branch. These tests pin the shape that keeps both safe.
const (
	refreshWorkflow    = "cassette-refresh.yml"
	sweeperWorkflow    = "cassette-sweeper.yml"
	refreshEnvironment = "cassette-refresh"
	sweeperEnvironment = "cassette-sweeper"
	mainOnly           = "github.ref == 'refs/heads/main'"
)

func cassetteWorkflows(t *testing.T) map[string]workflowFile {
	t.Helper()
	all := loadWorkflows(t)
	for _, name := range []string{refreshWorkflow, sweeperWorkflow} {
		if _, ok := all[name]; !ok {
			t.Fatalf("%s not found", name)
		}
	}
	return all
}

// TestCassetteRefresh_DispatchOnly: a refresh costs money and needs the
// owner, so it never runs on a schedule, a push or a pull request. The
// sweeper runs hourly, by hand and when a refresh ends.
func TestCassetteRefresh_DispatchOnly(t *testing.T) {
	all := cassetteWorkflows(t)
	refresh := all[refreshWorkflow]
	if got := strings.Join(triggerNames(&refresh), ","); got != "workflow_dispatch" {
		t.Errorf("%s triggers = %s; want only workflow_dispatch", refreshWorkflow, got)
	}
	sweeper := all[sweeperWorkflow]
	if got := strings.Join(triggerNames(&sweeper), ","); got != "schedule,workflow_dispatch,workflow_run" {
		t.Errorf("%s triggers = %s; want schedule, workflow_dispatch and workflow_run", sweeperWorkflow, got)
	}
}

// TestCassetteSweeper_DispatchIsADryRun: by hand, the sweeper deletes only
// when asked; otherwise it deletes. After a refresh it takes only that run's
// resources, whatever their age, and waits until they are gone.
func TestCassetteSweeper_DispatchIsADryRun(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", sweeperWorkflow)) //nolint:gosec // #nosec G304 -- repository workflow files
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		On struct {
			Dispatch struct {
				Inputs map[string]struct {
					Default any `yaml:"default"`
				} `yaml:"inputs"`
			} `yaml:"workflow_dispatch"`
		} `yaml:"on"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	if in, ok := wf.On.Dispatch.Inputs["delete"]; !ok || in.Default != false {
		t.Errorf("workflow_dispatch input delete = %+v; want default false (a dry run)", wf.On.Dispatch.Inputs)
	}
	sweeps := 0
	for id, j := range cassetteWorkflows(t)[sweeperWorkflow].Jobs {
		// A fork's pull request can start a workflow named like the refresh.
		if !strings.Contains(j.If, "(github.event_name != 'workflow_run' || github.event.workflow_run.event == 'workflow_dispatch') &&") {
			t.Errorf("%s: job %q follows a refresh that nobody dispatched", sweeperWorkflow, id)
		}
		for _, s := range j.Steps {
			if !strings.Contains(s.Run, "scripts/refresh/sweep-") {
				continue
			}
			sweeps++
			if s.Env["DELETE"] != "${{ github.event_name != 'workflow_dispatch' || inputs.delete }}" ||
				!strings.Contains(s.Run, `if [ "$DELETE" = true ]; then args+=(--force); fi`) {
				t.Errorf("%s: job %q sweeps without the delete switch", sweeperWorkflow, id)
			}
			if s.Env["ENDED_RUN"] != "${{ github.event.workflow_run.id }}" ||
				!strings.Contains(s.Run, `if [ -n "$ENDED_RUN" ]; then args+=(--run-id "$ENDED_RUN" --age 0 --wait-gone`) {
				t.Errorf("%s: job %q does not limit the sweep after a refresh to that run", sweeperWorkflow, id)
			}
		}
	}
	if sweeps != 3 {
		t.Errorf("%s runs %d sweep steps; want one per cloud", sweeperWorkflow, sweeps)
	}
}

// TestCassetteRefresh_TeardownAlwaysRuns: teardown needs the refresh job
// and runs whatever it did (failed, canceled, rejected), and each of its
// steps does too, so a canceled run is still torn down.
func TestCassetteRefresh_TeardownAlwaysRuns(t *testing.T) {
	wf := cassetteWorkflows(t)[refreshWorkflow]
	td, ok := wf.Jobs["teardown"]
	if !ok {
		t.Fatalf("%s has no teardown job", refreshWorkflow)
	}
	if !contains(td.Needs, "clouds") || !contains(td.Needs, "refresh") {
		t.Errorf("teardown needs %v; want clouds and refresh", td.Needs)
	}
	if !strings.HasPrefix(td.If, "always() && ") {
		t.Errorf("teardown `if` = %q; want it to start with always()", td.If)
	}
	if td.Environment != sweeperEnvironment {
		t.Errorf("teardown runs in %q; want %s, which needs no approval", td.Environment, sweeperEnvironment)
	}
	sweeps := 0
	for _, s := range td.Steps {
		if s.If != "" && !strings.Contains(s.If, "always()") {
			t.Errorf("teardown step %q has `if` %q without always(); a canceled run would skip it", s.Name, s.If)
		}
		if strings.Contains(s.Run, "scripts/refresh/sweep-") {
			sweeps++
			if !strings.Contains(s.Run, `--run-id "$RUN_ID" --age 0 --force --wait-gone`) {
				t.Errorf("teardown step %q does not delete this run's resources and wait until they are gone", s.Name)
			}
		}
	}
	if sweeps != 3 {
		t.Errorf("teardown has %d sweep steps; want one per cloud", sweeps)
	}
}

// TestCassetteWorkflows_Timeouts: a hung job would keep paying for the
// resources, so every job has a timeout.
func TestCassetteWorkflows_Timeouts(t *testing.T) {
	all := cassetteWorkflows(t)
	for _, name := range []string{refreshWorkflow, sweeperWorkflow} {
		for id, j := range all[name].Jobs {
			if j.Timeout <= 0 || j.Timeout > 60 {
				t.Errorf("%s: job %q timeout-minutes = %d; want 1 to 60", name, id, j.Timeout)
			}
		}
	}
}

// TestCassetteWorkflows_CredentialsStayInTheirEnvironments: the refresh and
// sweeper identities trust only these two environments, which allow only
// main. A job that mints an OIDC token outside them, or uses them from
// another workflow or another ref, would hand those identities out.
func TestCassetteWorkflows_CredentialsStayInTheirEnvironments(t *testing.T) {
	all := cassetteWorkflows(t)
	inEnv := 0
	for name, wf := range all {
		for id, j := range wf.Jobs {
			if checkCassetteJobEnvironment(t, name, id, &j) {
				inEnv++
			}
		}
	}
	// refresh, teardown; aws, gcp, azure.
	if inEnv != 5 {
		t.Errorf("%d cassette jobs run in the two environments; want 5", inEnv)
	}
	j := all[refreshWorkflow].Jobs["refresh"]
	if j.Environment != refreshEnvironment {
		t.Errorf("%s: refresh runs in %q; want %s (owner approval)", refreshWorkflow, j.Environment, refreshEnvironment)
	}
	if !refusesNonMain(&j) {
		t.Errorf("%s: refresh does not fail a run from a ref other than main", refreshWorkflow)
	}
	// The sweep after attempt 1 is scoped by run ID, which attempt 2 shares.
	if !strings.Contains(j.Steps[1].Run, `"$GITHUB_RUN_ATTEMPT" != 1`) {
		t.Errorf("%s: refresh does not refuse a re-run before anything else", refreshWorkflow)
	}
}

// checkCassetteJobEnvironment reports whether the job runs in one of the
// two cassette environments, and flags it if it breaks their rules.
func checkCassetteJobEnvironment(t *testing.T, name, id string, j *workflowJob) bool {
	t.Helper()
	env := string(j.Environment)
	ours := env == refreshEnvironment || env == sweeperEnvironment
	cassette := name == refreshWorkflow || name == sweeperWorkflow
	switch {
	case ours && !cassette:
		t.Errorf("%s: job %q uses the %s environment; only the cassette workflows may", name, id, env)
	case !cassette:
	case j.Permissions["id-token"] == permWrite && !ours:
		t.Errorf("%s: job %q can mint an OIDC token outside the cassette environments", name, id)
	case ours && (!guarded(j.If) || !strings.Contains(j.If, mainOnly+" && ")):
		t.Errorf("%s: job %q `if` = %q; want %s and the ref guard", name, id, j.If, mainOnly)
	}
	return ours && cassette
}

func refusesNonMain(j *workflowJob) bool {
	for _, st := range j.Steps {
		if strings.Contains(st.Run, "refs/heads/main) ;;") && strings.Contains(st.Run, "exit 1") {
			return true
		}
	}
	return false
}

// TestCassetteRefresh_OnlyRefreshWritesContents: only the refresh job may
// write to the repository.
func TestCassetteRefresh_OnlyRefreshWritesContents(t *testing.T) {
	all := cassetteWorkflows(t)
	for _, name := range []string{refreshWorkflow, sweeperWorkflow} {
		for id, j := range all[name].Jobs {
			if j.Permissions["contents"] == permWrite && (name != refreshWorkflow || id != "refresh") {
				t.Errorf("%s: job %q has contents: write; only the refresh job may", name, id)
			}
		}
	}
	if rec := all[refreshWorkflow].Jobs["refresh"]; rec.Permissions["contents"] != permWrite {
		t.Error("the refresh job cannot push its branch")
	}
}

// pushes: the step runs `git ... push` (`git -c <auth> push` spans two
// lines in the workflow).
func pushes(s *workflowStep) bool {
	return strings.Contains(s.Run, "git ") && strings.Contains(s.Run, " push ")
}

// recordStepIndexes finds the redaction gate, conformance and push steps
// of the refresh job (-1 when missing).
func recordStepIndexes(t *testing.T, rec *workflowJob) (gate, conformance, push int) {
	t.Helper()
	gate, conformance, push = -1, -1, -1
	for i := range rec.Steps {
		s := &rec.Steps[i]
		switch {
		case strings.Contains(s.Run, "go run ./scripts/cassettescrub check") && strings.Contains(s.Run, "scripts/check-fixtures.sh"):
			gate = i
		case strings.Contains(s.Run, "-run Conformance"):
			conformance = i
		case pushes(s):
			if push >= 0 {
				t.Error("the refresh job pushes more than once")
			}
			push = i
		}
	}
	return gate, conformance, push
}

// TestCassetteRefresh_PushComesAfterTheGate: the refresh job pushes once,
// to a cassette-refresh/ branch, never main, and only after the redaction
// gate passed. The conformance tests run after the push, so a recording that
// breaks one is kept (recording it again costs money), and after the gate,
// because their output is printed.
func TestCassetteRefresh_PushComesAfterTheGate(t *testing.T) {
	rec := cassetteWorkflows(t)[refreshWorkflow].Jobs["refresh"]
	gate, conformance, push := recordStepIndexes(t, &rec)
	if gate < 0 || conformance < 0 || push < 0 {
		t.Fatalf("record steps: redaction gate %d, conformance %d, push %d; want all three", gate, conformance, push)
	}
	if push <= gate || conformance <= push {
		t.Errorf("want the redaction gate (step %d), then the push (%d), then the conformance tests (%d)", gate, push, conformance)
	}
	p := rec.Steps[push]
	if !strings.Contains(p.Run, `"HEAD:refs/heads/$BRANCH"`) || p.Env["BRANCH"] != "cassette-refresh/${{ github.run_id }}-${{ matrix.cloud }}" {
		t.Errorf("the push step does not push to cassette-refresh/<run id>-<cloud>: %q", p.Run)
	}
	if strings.Contains(p.Run, "main") {
		t.Errorf("the push step mentions main: %q", p.Run)
	}
	// A step that runs after a failure could push past a failed gate.
	for i := 0; i <= push; i++ {
		if c := rec.Steps[i].If; c != "" && !strings.HasPrefix(c, "env.REFRESH_") {
			t.Errorf("record step %q has `if` %q; a step that survives a failed gate could push", rec.Steps[i].Name, c)
		}
	}
}

// TestCassetteRefresh_NothingBilledBeforeTheRecordersBuild: the recorders
// compile before anything is created, and Azure is logged in to again right
// before recording, because its login token lasts five minutes.
func TestCassetteRefresh_NothingBilledBeforeTheRecordersBuild(t *testing.T) {
	at := map[string]int{}
	for i, s := range cassetteWorkflows(t)[refreshWorkflow].Jobs["refresh"].Steps {
		at[s.Name] = i
	}
	order := []string{"Compile the recorders", "Create the resources", "Wait until they are ready",
		"Log in to Azure again", "Fetch the token the Azure recorders use", "Record"}
	for i, name := range order {
		if _, ok := at[name]; !ok {
			t.Fatalf("no step %q", name)
		}
		if i > 0 && at[name] <= at[order[i-1]] {
			t.Errorf("step %q must come after %q", name, order[i-1])
		}
	}
}

// TestCassetteWorkflows_NothingLeavesTheRunner: the recorders and the
// sweepers see real resource names and IDs. No artifact is uploaded and no
// test runs with -v, whose output would reach the public log.
func TestCassetteWorkflows_NothingLeavesTheRunner(t *testing.T) {
	all := cassetteWorkflows(t)
	for _, name := range []string{refreshWorkflow, sweeperWorkflow} {
		for id, j := range all[name].Jobs {
			for _, s := range j.Steps {
				if strings.HasPrefix(s.Uses, "actions/upload-artifact@") {
					t.Errorf("%s: job %q uploads an artifact", name, id)
				}
				for _, f := range strings.Fields(s.Run) {
					if f == "-v" || strings.HasPrefix(f, "-test.v") {
						t.Errorf("%s: job %q step %q runs with %s", name, id, s.Name, f)
					}
				}
			}
		}
	}
}

// TestCassetteWorkflows_IdentifiersAreSecrets: the log prints variables
// and masks secrets, and the repository is public. Every account,
// project, subscription and tenant identifier comes from a secret; the
// only variables are the per-cloud switches.
func TestCassetteWorkflows_IdentifiersAreSecrets(t *testing.T) {
	allowed := map[string]bool{"CASSETTE_REFRESH_AWS": true, "CASSETTE_REFRESH_GCP": true, "CASSETTE_REFRESH_AZURE": true}
	identifierInput := regexp.MustCompile(`(?i)(role|account|project|subscription|tenant|client|provider|bucket)`)
	all := cassetteWorkflows(t)
	for _, name := range []string{refreshWorkflow, sweeperWorkflow} {
		data, err := os.ReadFile(filepath.Join("..", ".github", "workflows", name)) //nolint:gosec // #nosec G304 -- repository workflow files
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`vars\.([A-Z0-9_]+)`).FindAllStringSubmatch(string(data), -1) {
			if !allowed[m[1]] {
				t.Errorf("%s reads vars.%s; store identifiers as environment secrets", name, m[1])
			}
		}
		for id, j := range all[name].Jobs {
			for _, s := range j.Steps {
				check := func(kind string, kv map[string]string) {
					for k, v := range kv {
						if !identifierInput.MatchString(k) || strings.HasPrefix(k, "role-session") || strings.HasPrefix(k, "mask-") {
							continue
						}
						if !strings.HasPrefix(v, "${{ secrets.") {
							t.Errorf("%s: job %q step %q %s %s = %q; an identifier must come from a secret", name, id, s.Name, kind, k, v)
						}
					}
				}
				check("with", s.With)
				check("env", s.Env)
			}
		}
	}
}

// TestCassetteRefresh_ARefusedResourceCostsOnlyItsRecording: every recorder
// provision-azure.sh can report as lost is one the workflow runs, and the
// workflow reads the list.
func TestCassetteRefresh_ARefusedResourceCostsOnlyItsRecording(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("refresh", "provision-azure.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var runs strings.Builder
	j := cassetteWorkflows(t)[refreshWorkflow].Jobs["refresh"]
	for _, s := range j.Steps {
		runs.WriteString(s.Run + "\n")
	}
	if n := strings.Count(runs.String(), `REFRESH_NOT_CREATED="$RUNNER_TEMP/not-created.txt"`); n != 2 {
		t.Errorf("REFRESH_NOT_CREATED is set %d times; want create and wait", n)
	}
	if !strings.Contains(runs.String(), `if grep -qxF "$test" "$RUNNER_TEMP/not-created.txt"`) {
		t.Error("the record step does not skip a recorder whose resource is missing")
	}
	names := regexp.MustCompile(`TestRecord[A-Za-z]+`).FindAllString(string(script), -1)
	if len(names) == 0 {
		t.Fatal("provision-azure.sh names no recorder")
	}
	for _, n := range names {
		if !regexp.MustCompile(`record internal/sources/azure/\S+ \S+ ` + n + ` `).MatchString(runs.String()) {
			t.Errorf("%s is not a recorder the workflow runs for Azure", n)
		}
	}
}
