// Command cassettescrub scrubs re-recorded go-vcr cassettes of real
// test-account identifiers before they are pushed to the public repo, and
// gates the result.
//
//	go run ./scripts/cassettescrub scrub FILE.yaml...  # rewrite in place
//	go run ./scripts/cassettescrub check FILE.yaml...  # exit 1 on any leak
//
// The real values come only from the SCRUB_* environment variables (see
// identifiers.go). Neither mode ever prints them or any matched value: the
// workflow log is public. check prints "FILE:LINE: category" per hit.
//
// This complements sourcetest.RedactInteraction, which the recorder already
// runs on every interaction (tokens, access keys, emails, 12-digit IDs). This
// pass removes what that generic hook cannot know: the specific account,
// project, subscription and tenant IDs, per-run name suffixes, GUIDs, public
// IPs and AWS endpoint hashes.
package main

import (
	"fmt"
	"io"
	"os"
)

const (
	exitOK        = 0
	exitViolation = 1
	exitUsage     = 2
)

const usage = "usage: cassettescrub scrub|check FILE.yaml..."

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		logf(stderr, "%s\n", usage)
		return exitUsage
	}
	ids := identifiersFromEnv(getenv)
	files := args[1:]
	switch args[0] {
	case "scrub":
		for _, f := range files {
			if err := scrubFile(f, ids); err != nil {
				logf(stderr, "cassettescrub: %v\n", err)
				return exitUsage
			}
		}
		return exitOK
	case "check":
		if len(ids.denylist()) == 0 {
			// Not fatal (the pattern checks still run), but a workflow that
			// forgot its secrets should be visible in the log.
			logf(stderr, "cassettescrub: warning: no SCRUB_* identifiers set; denylist check is empty\n")
		}
		total := 0
		for _, f := range files {
			n, err := checkFile(f, ids, stdout)
			if err != nil {
				logf(stderr, "cassettescrub: %s: %v\n", f, err)
				return exitUsage
			}
			total += n
		}
		if total > 0 {
			logf(stderr, "cassettescrub: %d violation(s); run scrub, or fix by hand without printing the value\n", total)
			return exitViolation
		}
		return exitOK
	default:
		logf(stderr, "%s\n", usage)
		return exitUsage
	}
}

// logf writes a status line. A failed write to stderr leaves nothing useful to
// do; the exit code still carries the result.
func logf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) //nolint:errcheck // status output
}
