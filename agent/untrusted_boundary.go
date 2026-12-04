package agent

import (
	"strings"

	"larva/config"
)

// untrustedBoundaryEnabled reports whether Norma's untrusted-output boundary
// (agentcore.Options.UntrustedOutputBoundary: tool results framed between
// nonce-tagged markers) is on. It is on by default: unset, empty or any other
// value keeps it on; only LARVA_UNTRUSTED_BOUNDARY / ARTEX_UNTRUSTED_BOUNDARY
// set to "0", "false", "off" or "no" (case- and space-insensitive) turns it off.
func untrustedBoundaryEnabled() bool {
	switch strings.ToLower(config.Env("UNTRUSTED_BOUNDARY")) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}
