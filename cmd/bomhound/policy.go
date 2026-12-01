package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/bomhound/pkg/epvp"
)

func runPolicy(args []string) int {
	return runPolicyIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runPolicyIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: bomhound policy <manifest|validate> [--json|--stdin]")
		return 2
	}
	switch args[0] {
	case "manifest":
		fs := flag.NewFlagSet("bomhound policy manifest", flag.ContinueOnError)
		fs.SetOutput(stderr)
		_ = fs.Bool("json", true, "Emit PPMS v1 manifest JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		raw := epvp.ManifestBytes()
		_, _ = stdout.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			_, _ = fmt.Fprintln(stdout)
		}
		return 0
	case "validate":
		fs := flag.NewFlagSet("bomhound policy validate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		useStdin := fs.Bool("stdin", false, "Read EPVP v1 JSON envelope from stdin (required)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if !*useStdin || fs.NArg() > 0 {
			fmt.Fprintln(stderr, "Error: bomhound policy validate requires --stdin with no positional arguments")
			return 2
		}
		resp := epvp.ValidateReader(stdin)
		_ = json.NewEncoder(stdout).Encode(resp)
		if !resp.Valid {
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "Error: unknown policy subcommand %q (expected manifest or validate)\n", args[0])
		return 2
	}
}
