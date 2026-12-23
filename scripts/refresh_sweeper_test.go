package scripts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The cassette-refresh scripts (scripts/refresh/) run against real cloud
// accounts with delete permissions, and GCP IAM cannot limit a delete to
// labeled resources. These tests run them against stub aws, gcloud and az
// commands and pin what they may delete: only resources tagged
// sigcomply-e2e=cassette-refresh, only when old enough or named by
// --run-id with --age 0, and nothing at all on a dry run.

// sweepNow is the fixed clock (SWEEP_NOW) every test runs at.
const sweepNow = 1_800_000_000

const (
	argForce      = "--force"
	gcpProjectEnv = "GCP_PROJECT=e2e-project"
	verbDelEKS    = "delete-cluster"
	idOldRDS      = "old-rds"
)

// stubScript stands in for aws, gcloud and az. It logs each call, then
// answers from rules.tsv: a bash glob over the whole command line, the
// fixture to print on stdout ("-" for none), the exit code, and text for
// stderr. Newlines in arguments are logged as \n, one call per line.
const stubScript = `#!/usr/bin/env bash
cmd="$(basename "$0") $*"
cmd="${cmd//$'\n'/\\n}"
printf '%s\n' "$cmd" >> "$STUB_LOG"
while IFS=$'\t' read -r pat file code errtext; do
  [ -n "$pat" ] || continue
  if [[ "$cmd" == $pat ]]; then
    if [ -n "$file" ] && [ "$file" != "-" ]; then cat "$STUB_DIR/$file"; fi
    if [ -n "$errtext" ]; then printf '%s\n' "$errtext" >&2; fi
    exit "${code:-0}"
  fi
done < "$STUB_DIR/rules.tsv"
exit 0
`

type stubRule struct {
	pattern string // bash glob over "<tool> <args...>"
	body    string // fixture content
	exit    int
	stderr  string
}

type stubEnv struct {
	dir string
	log string
}

func newStubs(t *testing.T, rules []stubRule) *stubEnv {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"aws", "gcloud", "az"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte(stubScript), 0o700); err != nil { //nolint:gosec // #nosec G306 -- an executable test stub
			t.Fatal(err)
		}
	}
	var tsv strings.Builder
	for i, r := range rules {
		file := "-"
		if r.body != "" {
			file = fmt.Sprintf("fixture-%d.json", i)
			if err := os.WriteFile(filepath.Join(dir, file), []byte(r.body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(&tsv, "%s\t%s\t%d\t%s\n", r.pattern, file, r.exit, r.stderr)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.tsv"), []byte(tsv.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return &stubEnv{dir: dir, log: filepath.Join(dir, "calls.log")}
}

// run runs a refresh script with the stubs first on PATH and returns its
// exit code, its output and the stub calls it made.
func (s *stubEnv) run(t *testing.T, script string, env []string, args ...string) (code int, out, calls string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{filepath.Join("refresh", script)}, args...)...) //nolint:gosec // #nosec G204 -- fixed repository scripts
	cmd.Env = append([]string{
		"PATH=" + filepath.Join(s.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + s.dir,
		"STUB_DIR=" + s.dir,
		"STUB_LOG=" + s.log,
		fmt.Sprintf("SWEEP_NOW=%d", sweepNow),
		"SWEEP_POLL=0",
		"WAIT_POLL=0",
	}, env...)
	b, err := cmd.CombinedOutput()
	code = 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("%s: %v", script, err)
		}
		code = ee.ExitCode()
	}
	logged, err := os.ReadFile(s.log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return code, string(b), string(logged)
}

// The refresh's tag names (scripts/refresh/lib.sh). The selector's value
// is the same string as the refresh's GitHub environment.
const (
	tagSelector = "sigcomply-e2e"
	tagExpires  = "sigcomply-e2e-expires"
)

// Tag sets. "old" is past its expiry, "young" was created a minute ago,
// "other" carries the tag with a different value, "untagged" has none.
func awsTags(run string, created, expires int) string {
	return awsTagList(map[string]string{
		tagSelector: refreshEnvironment, "sigcomply-e2e-run": run,
		"sigcomply-e2e-created": strconv.Itoa(created), tagExpires: strconv.Itoa(expires),
	})
}

// awsTagList renders tags as the AWS CLI's [{"Key": ..., "Value": ...}]
// list, sorted so the fixtures are stable.
func awsTagList(tags map[string]string) string {
	type pair struct {
		K string `json:"Key"`
		V string `json:"Value"`
	}
	names := make([]string, 0, len(tags))
	for n := range tags {
		names = append(names, n)
	}
	sort.Strings(names)
	list := make([]pair, 0, len(names))
	for _, n := range names {
		list = append(list, pair{K: n, V: tags[n]})
	}
	b, err := json.Marshal(list)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func tagMap(run string, created, expires int) string {
	return fmt.Sprintf(`{"sigcomply-e2e":"cassette-refresh","sigcomply-e2e-run":%q,"sigcomply-e2e-created":"%d","sigcomply-e2e-expires":"%d"}`,
		run, created, expires)
}

const (
	oldCreated   = sweepNow - 5*3600
	oldExpires   = sweepNow - 2*3600
	youngCreated = sweepNow - 60
	youngExpires = sweepNow + 3*3600
)

func awsRules() []stubRule {
	return []stubRule{
		{pattern: "aws eks list-clusters*", body: `{"clusters":["old-eks","young-eks","prod-eks"]}`},
		{pattern: "aws eks describe-cluster --name old-eks *", body: `{"cluster":{"name":"old-eks","status":"ACTIVE","tags":` + tagMap("111", oldCreated, oldExpires) + `}}`},
		{pattern: "aws eks describe-cluster --name young-eks *", body: `{"cluster":{"name":"young-eks","status":"ACTIVE","tags":` + tagMap("111", youngCreated, youngExpires) + `}}`},
		{pattern: "aws eks describe-cluster --name prod-eks *", body: `{"cluster":{"name":"prod-eks","status":"ACTIVE","tags":{"team":"prod"}}}`},
		{pattern: "aws rds describe-db-instances*", body: `{"DBInstances":[
			{"DBInstanceIdentifier":"old-rds","DBInstanceStatus":"available","TagList":` + awsTags("222", oldCreated, oldExpires) + `},
			{"DBInstanceIdentifier":"young-rds","DBInstanceStatus":"available","TagList":` + awsTags("222", youngCreated, youngExpires) + `},
			{"DBInstanceIdentifier":"other-rds","DBInstanceStatus":"available","TagList":` + awsTagList(map[string]string{tagSelector: "live-fixture", tagExpires: "1"}) + `},
			{"DBInstanceIdentifier":"norun-rds","DBInstanceStatus":"available","TagList":` + awsTagList(map[string]string{tagSelector: refreshEnvironment, tagExpires: "1"}) + `},
			{"DBInstanceIdentifier":"prod-rds","DBInstanceStatus":"available"}]}`},
		// The stub ignores --filters, so the untagged instance proves the
		// script checks the tag itself.
		{pattern: "aws ec2 describe-instances*", body: `{"Reservations":[{"Instances":[
			{"InstanceId":"i-old","State":{"Name":"running"},"Tags":` + awsTags("111", oldCreated, oldExpires) + `},
			{"InstanceId":"i-prod","State":{"Name":"running"},"Tags":` + awsTagList(map[string]string{"Name": "prod"}) + `}]}]}`},
		{pattern: "aws resourcegroupstaggingapi get-resources*", body: `{"ResourceTagMappingList":[
			{"ResourceARN":"arn:aws:kms:us-east-1:000000000000:key/key-old","Tags":` + awsTags("111", oldCreated, oldExpires) + `},
			{"ResourceARN":"arn:aws:kms:us-east-1:000000000000:key/key-pending","Tags":` + awsTags("111", oldCreated, oldExpires) + `},
			{"ResourceARN":"arn:aws:logs:us-east-1:000000000000:log-group:/aws/eks/old-eks/cluster:*","Tags":` + awsTags("111", oldCreated, oldExpires) + `}]}`},
		{pattern: "aws kms describe-key --key-id key-pending *", body: "PendingDeletion\n"},
		{pattern: "aws kms describe-key *", body: "Enabled\n"},
	}
}

// deleteVerbs are the CLI calls that change or remove a resource.
var deleteVerbs = []string{
	verbDelEKS, "delete-db-instance", "modify-db-instance", "terminate-instances",
	"schedule-key-deletion", "delete-log-group", " delete ", " patch ",
}

func assertNoDeletes(t *testing.T, calls string) {
	t.Helper()
	for _, v := range deleteVerbs {
		if strings.Contains(calls, v) {
			t.Errorf("a call contains %q, but nothing may be deleted here:\n%s", v, calls)
		}
	}
}

func deleted(calls, verb, id string) bool {
	for _, line := range strings.Split(calls, "\n") {
		if strings.Contains(line, verb) && (strings.Contains(line, " "+id+" ") || strings.HasSuffix(line, " "+id)) {
			return true
		}
	}
	return false
}

func TestSweepAWS_DryRunDeletesNothing(t *testing.T) {
	s := newStubs(t, awsRules())
	code, out, calls := s.run(t, "sweep-aws.sh", nil)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	assertNoDeletes(t, calls)
	for _, want := range []string{"would delete eks old-eks", "would delete rds old-rds", "would delete ec2 i-old",
		"would delete kms key-old", "would delete logs /aws/eks/old-eks/cluster", "keep    eks young-eks (too young)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "arn:aws") {
		t.Errorf("the log shows an ARN, which names the account:\n%s", out)
	}
}

func TestSweepAWS_ForceDeletesOnlyTaggedAndOld(t *testing.T) {
	s := newStubs(t, awsRules())
	code, out, calls := s.run(t, "sweep-aws.sh", nil, argForce)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, d := range []struct{ verb, id string }{
		{"eks delete-cluster", "old-eks"}, {"rds modify-db-instance", idOldRDS}, {"rds delete-db-instance", idOldRDS},
		{"ec2 terminate-instances", "i-old"}, {"kms schedule-key-deletion", "key-old"}, {"logs delete-log-group", "/aws/eks/old-eks/cluster"},
		// Tagged and expired, with no run tag: empty fields must not shift
		// the expiry into another column.
		{"rds delete-db-instance", "norun-rds"},
	} {
		if !deleted(calls, d.verb, d.id) {
			t.Errorf("no %s for %s:\n%s", d.verb, d.id, calls)
		}
	}
	for _, id := range []string{"young-eks", "prod-eks", "young-rds", "other-rds", "prod-rds", "i-prod", "key-pending"} {
		for _, v := range deleteVerbs {
			if deleted(calls, v, id) {
				t.Errorf("%s was deleted (%s); it is untagged, young, someone else's or already pending:\n%s", id, v, calls)
			}
		}
	}
	// Deletion protection comes off before the delete.
	if i, j := strings.Index(calls, "modify-db-instance --db-instance-identifier old-rds"), strings.Index(calls, "delete-db-instance --db-instance-identifier old-rds"); i < 0 || j < i {
		t.Errorf("modify-db-instance must precede delete-db-instance:\n%s", calls)
	}
}

func TestSweepAWS_RunIDScopesTeardown(t *testing.T) {
	s := newStubs(t, awsRules())
	code, out, calls := s.run(t, "sweep-aws.sh", nil, "--run-id", "111", "--age", "0", argForce)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// Run 111's resources go whatever their age; run 222's stay, old or not.
	for _, d := range []struct{ verb, id string }{
		{verbDelEKS, "old-eks"}, {verbDelEKS, "young-eks"}, {"terminate-instances", "i-old"},
	} {
		if !deleted(calls, d.verb, d.id) {
			t.Errorf("run 111's %s was not deleted:\n%s", d.id, calls)
		}
	}
	for _, id := range []string{idOldRDS, "young-rds", "norun-rds", "prod-eks", "i-prod"} {
		for _, v := range deleteVerbs {
			if deleted(calls, v, id) {
				t.Errorf("%s is not run 111's but was deleted (%s):\n%s", id, v, calls)
			}
		}
	}
}

func TestSweep_RefusesUnsafeArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--age", "0", argForce},
		{"--wait-gone", "60", argForce},
		{"--run-id", "abc", argForce},
		{"--age", "-5", argForce},
		{"--bogus"},
	} {
		for _, script := range []string{"sweep-aws.sh", "sweep-gcp.sh", "sweep-azure.sh"} {
			s := newStubs(t, awsRules())
			code, out, calls := s.run(t, script, []string{gcpProjectEnv}, args...)
			if code == 0 {
				t.Errorf("%s %v: exit 0; want a refusal:\n%s", script, args, out)
			}
			if calls != "" {
				t.Errorf("%s %v: called the cloud CLI before refusing:\n%s", script, args, calls)
			}
		}
	}
}

func TestSweepAWS_ListingFailureDeletesNothing(t *testing.T) {
	rules := append([]stubRule{{pattern: "aws rds describe-db-instances*", exit: 255, stderr: "AccessDenied"}}, awsRules()...)
	s := newStubs(t, rules)
	code, out, calls := s.run(t, "sweep-aws.sh", nil, argForce)
	if code == 0 {
		t.Fatalf("exit 0 after a failed listing:\n%s", out)
	}
	assertNoDeletes(t, calls)
}

func TestSweepAWS_AlreadyGoneIsNotAFailure(t *testing.T) {
	rules := append([]stubRule{
		{pattern: "aws eks delete-cluster*", exit: 254, stderr: "An error occurred (ResourceNotFoundException) when calling the DeleteCluster operation"},
	}, awsRules()...)
	s := newStubs(t, rules)
	if code, out, _ := s.run(t, "sweep-aws.sh", nil, argForce); code != 0 {
		t.Fatalf("exit %d; an already-deleted cluster must not fail the sweep:\n%s", code, out)
	}

	rules[0].stderr = "An error occurred (AccessDeniedException)"
	s = newStubs(t, rules)
	if code, out, _ := s.run(t, "sweep-aws.sh", nil, argForce); code == 0 {
		t.Fatalf("exit 0 though a delete was denied:\n%s", out)
	}
}

func TestSweepAWS_WaitGoneFailsWhileTheRunHasResources(t *testing.T) {
	s := newStubs(t, awsRules())
	code, out, _ := s.run(t, "sweep-aws.sh", nil, "--run-id", "111", "--age", "0", argForce, "--wait-gone", "0")
	if code == 0 || !strings.Contains(out, "still has resources") {
		t.Fatalf("exit %d; want a failure naming what is left:\n%s", code, out)
	}
	// A run with nothing left passes.
	code, out, _ = s.run(t, "sweep-aws.sh", nil, "--run-id", "999", "--age", "0", "--wait-gone", "0")
	if code != 0 {
		t.Fatalf("exit %d for a run with no resources:\n%s", code, out)
	}
}

func gcpLabels(run string, created, expires int) string { return tagMap(run, created, expires) }

func gcpRules() []stubRule {
	return []stubRule{
		{pattern: "gcloud container clusters list*", body: `[
			{"name":"old-gke","location":"us-east1-b","resourceLabels":` + gcpLabels("111", oldCreated, oldExpires) + `},
			{"name":"prod-gke","location":"us-east1-b","resourceLabels":{"env":"prod"}},
			{"name":"other-gke","location":"us-east1-b","resourceLabels":{"sigcomply-e2e":"live-fixture","sigcomply-e2e-expires":"1"}}]`},
		{pattern: "gcloud sql instances list*", body: `[
			{"name":"old-sql","state":"RUNNABLE","settings":{"userLabels":` + gcpLabels("111", oldCreated, oldExpires) + `}},
			{"name":"young-sql","state":"RUNNABLE","settings":{"userLabels":` + gcpLabels("111", youngCreated, youngExpires) + `}},
			{"name":"prod-sql","state":"RUNNABLE","settings":{}}]`},
		{pattern: "gcloud compute instances list*", body: `[
			{"name":"old-vm","zone":"https://www.googleapis.com/compute/v1/projects/e2e-project/zones/us-east1-b","labels":` + gcpLabels("222", oldCreated, oldExpires) + `},
			{"name":"prod-vm","zone":"https://www.googleapis.com/compute/v1/projects/e2e-project/zones/us-east1-b"}]`},
	}
}

func TestSweepGCP(t *testing.T) {
	env := []string{gcpProjectEnv}
	s := newStubs(t, gcpRules())
	code, out, calls := s.run(t, "sweep-gcp.sh", env)
	if code != 0 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	assertNoDeletes(t, calls)

	code, out, calls = s.run(t, "sweep-gcp.sh", env, argForce)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, d := range []struct{ verb, id string }{
		{"container clusters delete", "old-gke"}, {"sql instances patch", "old-sql"},
		{"sql instances delete", "old-sql"}, {"compute instances delete", "old-vm"},
	} {
		if !deleted(calls, d.verb, d.id) {
			t.Errorf("no %s for %s:\n%s", d.verb, d.id, calls)
		}
	}
	if !strings.Contains(calls, "compute instances delete old-vm --zone us-east1-b") {
		t.Errorf("the VM is deleted without its zone:\n%s", calls)
	}
	for _, id := range []string{"prod-gke", "other-gke", "young-sql", "prod-sql", "prod-vm"} {
		if deleted(calls, " delete", id) || deleted(calls, " patch", id) {
			t.Errorf("%s was deleted:\n%s", id, calls)
		}
	}

	s = newStubs(t, gcpRules())
	_, _, calls = s.run(t, "sweep-gcp.sh", env, "--run-id", "222", "--age", "0", argForce)
	if !deleted(calls, "compute instances delete", "old-vm") || deleted(calls, "delete", "old-gke") || deleted(calls, "delete", "old-sql") {
		t.Errorf("--run-id 222 must delete only run 222's VM:\n%s", calls)
	}
}

func azureResource(name, typ, rg, tags string) string {
	return fmt.Sprintf(`{"id":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/%s/providers/%s/%s","name":%q,"type":%q,"resourceGroup":%q,"tags":%s}`,
		rg, typ, name, name, typ, rg, tags)
}

func azureRules() []stubRule {
	old := tagMap("111", oldCreated, oldExpires)
	return []stubRule{{pattern: azResourceList, body: "[" + strings.Join([]string{
		azureResource("old-nic", "Microsoft.Network/networkInterfaces", "sigcomply-e2e-refresh-eastus", old),
		azureResource("old-vm", "Microsoft.Compute/virtualMachines", "sigcomply-e2e-refresh-eastus", old),
		azureResource("young-aks", "Microsoft.ContainerService/managedClusters", "sigcomply-e2e-refresh-eastus", tagMap("111", youngCreated, youngExpires)),
		azureResource("node-vmss", "Microsoft.Compute/virtualMachineScaleSets", "MC_sigcomply-e2e-refresh-eastus_aks_eastus", old),
		azureResource("old-cosmos", "Microsoft.DocumentDB/databaseAccounts", "SIGCOMPLY-E2E-REFRESH-EASTUS2", old),
		azureResource("prod-vm", "Microsoft.Compute/virtualMachines", "sigcomply-e2e-refresh-eastus", "null"),
		azureResource("other-rg-vm", "Microsoft.Compute/virtualMachines", "production", old),
		azureResource("other-tag-vm", "Microsoft.Compute/virtualMachines", "sigcomply-e2e-refresh-eastus", `{"sigcomply-e2e":"live-fixture","sigcomply-e2e-expires":"1"}`),
	}, ",") + "]"}}
}

func TestSweepAzure(t *testing.T) {
	s := newStubs(t, azureRules())
	code, out, calls := s.run(t, "sweep-azure.sh", nil)
	if code != 0 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	assertNoDeletes(t, calls)
	if strings.Contains(out, "/subscriptions/") {
		t.Errorf("the log shows a resource ID, which names the subscription:\n%s", out)
	}

	code, out, calls = s.run(t, "sweep-azure.sh", nil, argForce)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, id := range []string{"old-vm", "old-nic", "old-cosmos"} {
		if !strings.Contains(calls, "/"+id+"\n") {
			t.Errorf("%s was not deleted:\n%s", id, calls)
		}
	}
	for _, id := range []string{"young-aks", "node-vmss", "prod-vm", "other-rg-vm", "other-tag-vm"} {
		if strings.Contains(calls, "/"+id+"\n") {
			t.Errorf("%s was deleted; it is young, untagged or outside the refresh resource groups:\n%s", id, calls)
		}
	}
	// The VM goes before its NIC, which Azure will not delete while attached.
	if strings.Index(calls, "/old-vm\n") > strings.Index(calls, "/old-nic\n") {
		t.Errorf("the NIC was deleted before the VM:\n%s", calls)
	}
}

// azDeleted reports whether az resource delete ran for the resource named id
// (Azure deletes by full resource ID, which ends in /<name>).
func azDeleted(calls, id string) bool {
	for _, line := range strings.Split(calls, "\n") {
		if strings.HasPrefix(line, "az resource delete") && strings.HasSuffix(line, "/"+id) {
			return true
		}
	}
	return false
}

// TestSweepAzure_SkipsIndexGhosts: the tag index can list a resource that
// Azure already dropped. Teardown must count it as gone instead of waiting
// for it until the job fails, and must still wait for a real resource.
// azResourceList is the stub pattern for the sweeper's tagged-resource listing.
const azResourceList = "az resource list*"

func TestSweepAzure_SkipsIndexGhosts(t *testing.T) {
	run := tagMap("333", oldCreated, oldExpires)
	list := stubRule{pattern: azResourceList, body: "[" +
		azureResource("ghost-pg", "Microsoft.DBforPostgreSQL/flexibleServers", "sigcomply-e2e-refresh-westus3", run) + "," +
		azureResource("real-vm", "Microsoft.Compute/virtualMachines", "sigcomply-e2e-refresh-eastus", run) + "]"}
	ghost := stubRule{pattern: "az resource show --ids */ghost-pg *", exit: 3,
		stderr: "(ResourceNotFound) The Resource 'Microsoft.DBforPostgreSQL/flexibleServers/ghost-pg' was not found."}
	env := []string{"SWEEP_POLL=0"}

	s := newStubs(t, []stubRule{ghost, list})
	code, out, calls := s.run(t, "sweep-azure.sh", env, "--run-id", "333", "--age", "0", argForce, "--wait-gone", "0")
	if azDeleted(calls, "ghost-pg") {
		t.Errorf("the sweeper tried to delete a resource Azure reports as gone:\n%s", calls)
	}
	if !azDeleted(calls, "real-vm") {
		t.Errorf("the real VM was not deleted:\n%s", calls)
	}
	if code == 0 || !strings.Contains(out, "real-vm") {
		t.Errorf("with the real VM still listed, --wait-gone must fail and name it (exit %d):\n%s", code, out)
	}
	if strings.Contains(out, "ghost-pg") {
		t.Errorf("the ghost is reported as left:\n%s", out)
	}

	s = newStubs(t, []stubRule{ghost, {pattern: azResourceList, body: "[" +
		azureResource("ghost-pg", "Microsoft.DBforPostgreSQL/flexibleServers", "sigcomply-e2e-refresh-westus3", run) + "]"}})
	code, out, _ = s.run(t, "sweep-azure.sh", env, "--run-id", "333", "--age", "0", argForce, "--wait-gone", "0")
	if code != 0 || !strings.Contains(out, "nothing of run 333 is left") {
		t.Errorf("a run whose only listing is a ghost must count as torn down (exit %d):\n%s", code, out)
	}

	// Any other error keeps the resource listed: a failed check never hides it.
	s = newStubs(t, []stubRule{{pattern: "az resource show*", exit: 1, stderr: "AuthorizationFailed"}, list})
	_, _, calls = s.run(t, "sweep-azure.sh", env, "--run-id", "333", "--age", "0", argForce)
	if !azDeleted(calls, "ghost-pg") {
		t.Errorf("a resource whose check failed for another reason was skipped:\n%s", calls)
	}
}

// TestProvision_EveryCreateIsTagged: a resource without the refresh tags is
// invisible to the sweeper and would run until someone notices the bill.
func TestProvision_EveryCreateIsTagged(t *testing.T) {
	cases := []struct {
		script  string
		env     []string
		rules   []stubRule
		creates []string
	}{
		{
			script: "provision-aws.sh",
			env:    []string{"AWS_EKS_CLUSTER_ROLE_ARN=arn:aws:iam::000000000000:role/eks"},
			rules: []stubRule{
				{pattern: "aws ec2 describe-subnets*", body: "subnet-a\tsubnet-b\n"},
				{pattern: "aws kms create-key*", body: "arn:aws:kms:us-east-1:000000000000:key/k\n"},
				{pattern: "aws ssm get-parameter*", body: "ami-1\n"},
			},
			creates: []string{"kms create-key", "logs create-log-group", "eks create-cluster", "rds create-db-instance", "ec2 run-instances"},
		},
		{
			script:  "provision-gcp.sh",
			env:     []string{gcpProjectEnv, "GCP_NODE_SERVICE_ACCOUNT=node@example.com"},
			creates: []string{"container clusters create", "sql instances create", "compute instances create"},
		},
		{
			script:  "provision-azure.sh",
			creates: []string{"aks create", "vm create", "sql server create", "sql db create", "postgres flexible-server create", "cosmosdb create"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.script, func(t *testing.T) {
			s := newStubs(t, tc.rules)
			code, out, calls := s.run(t, tc.script, append([]string{"REFRESH_RUN_ID=4242"}, tc.env...), "create")
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			created := 0
			for _, line := range strings.Split(calls, "\n") {
				isCreate := false
				for _, c := range tc.creates {
					if strings.Contains(line, " "+c+" ") {
						isCreate = true
					}
				}
				if !isCreate {
					continue
				}
				created++
				for _, want := range []string{"sigcomply-e2e", "cassette-refresh", "sigcomply-e2e-run", "4242", "sigcomply-e2e-expires", "sigcomply-e2e-created"} {
					if !strings.Contains(line, want) {
						t.Errorf("create call lacks %q:\n%s", want, line)
					}
				}
			}
			if created != len(tc.creates) {
				t.Errorf("%d create calls; want %d (%v):\n%s", created, len(tc.creates), tc.creates, calls)
			}
		})
	}
}

func TestProvision_RequiresARunID(t *testing.T) {
	for _, script := range []string{"provision-aws.sh", "provision-gcp.sh", "provision-azure.sh"} {
		s := newStubs(t, nil)
		code, _, calls := s.run(t, script, []string{gcpProjectEnv}, "create")
		if code == 0 || calls != "" {
			t.Errorf("%s without REFRESH_RUN_ID: exit %d, calls %q; want a refusal before any call", script, code, calls)
		}
	}
}
