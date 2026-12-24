package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/bomhound/pkg/ux"
)

func runCompletionIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isBomhoundHelpArg(args[0]) {
		printCompletionUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("bomhound completion", flag.ContinueOnError)
	_ = fs.Bool("json", false, "Emit structured JSON errors on stderr")
	_ = fs.Bool("why", false, "Include progressive-disclosure context on stderr")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"json": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound completion", printCompletionUsage, stdout, stderr); handled {
		return code
	}

	if fs.NArg() != 1 {
		ffe := &ux.FixForwardError{
			Tool:           "bomhound",
			Code:           "BOMHOUND_COMPLETION_SHELL",
			Summary:        "Specify exactly one shell: bash, zsh, or fish",
			RemediationCmd: "bomhound completion zsh",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, wantsBomhoundJSON(args, os.Getenv), wantsBomhoundWhy(args))
		return 2
	}

	shell := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	switch shell {
	case "bash":
		_, _ = fmt.Fprint(stdout, bomhoundBashCompletion)
		return 0
	case "zsh":
		_, _ = fmt.Fprint(stdout, bomhoundZshCompletion)
		return 0
	case "fish":
		_, _ = fmt.Fprint(stdout, bomhoundFishCompletion)
		return 0
	default:
		ffe := &ux.FixForwardError{
			Tool:           "bomhound",
			Code:           "BOMHOUND_COMPLETION_UNSUPPORTED",
			Summary:        fmt.Sprintf("Unsupported shell %q (expected bash, zsh, or fish)", shell),
			RemediationCmd: "bomhound completion bash",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, wantsBomhoundJSON(args, os.Getenv), wantsBomhoundWhy(args))
		return 2
	}
}

func printCompletionUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound completion — Generate Shell Autocompletion Scripts

Usage:
  bomhound completion <bash|zsh|fish>

Examples:
  source <(bomhound completion bash)
  bomhound completion zsh > "${fpath[1]}/_bomhound"
  bomhound completion fish | source`)
}

const bomhoundBashCompletion = `_bomhound_completions() {
  local cur prev cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="generate enrich vex bundle doctor cache explain policy completion version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi
  case "${COMP_WORDS[1]}" in
    cache)
      COMPREPLY=( $(compgen -W "inspect vacuum clean" -- "${cur}") )
      return 0 ;;
    explain)
      COMPREPLY=( $(compgen -W "attribution cyclonedx apache-4c dmca-1202 sbom" -- "${cur}") )
      return 0 ;;
    policy)
      COMPREPLY=( $(compgen -W "manifest validate" -- "${cur}") )
      return 0 ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
      return 0 ;;
  esac
}
complete -F _bomhound_completions bomhound
`

const bomhoundZshCompletion = `#compdef bomhound
_bomhound() {
  local -a commands
  commands=(
    'generate:Generate CycloneDX SBOM via syft and enrich with bomhound'
    'enrich:Enrich CycloneDX SBOMs with copyrights and AI-BOM metadata'
    'vex:Generate, sign, and verify OpenVEX ML-DSA-87 DSSE attestations'
    'bundle:Assemble and verify offline EU CRA evidence bundles'
    'doctor:Check Locksmith auth, CNSA 2.0 posture, and XDG cache health'
    'cache:Inspect, vacuum, or clean content-addressed XDG cache'
    'explain:Explain attribution, cyclonedx, apache-4c, dmca-1202, or sbom'
    'policy:Emit PPMS manifest or validate EPVP policy envelopes'
    'completion:Generate shell completion scripts (bash, zsh, fish)'
    'version:Print version and exit'
  )
  _describe 'command' commands
}
_bomhound "$@"
`

const bomhoundFishCompletion = `complete -c bomhound -f -n '__fish_use_subcommand' -a 'generate enrich vex bundle doctor cache explain policy completion version help'
complete -c bomhound -f -n '__fish_seen_subcommand_from cache' -a 'inspect vacuum clean'
complete -c bomhound -f -n '__fish_seen_subcommand_from explain' -a 'attribution cyclonedx apache-4c dmca-1202 sbom'
complete -c bomhound -f -n '__fish_seen_subcommand_from policy' -a 'manifest validate'
complete -c bomhound -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
`
