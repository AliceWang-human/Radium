package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/subscription"
)

// ImportIssue values are stable public labels. Never wrap a parser error:
// decoders can include an input line or endpoint credentials in the message.
type ImportIssue string

func (p ImportIssue) Error() string { return string(p) }

const (
	EmptyText           ImportIssue = "import_empty"
	InvalidJSON         ImportIssue = "import_json_invalid"
	IncompleteWireGuard ImportIssue = "import_wireguard_incomplete"
	InvalidConfig       ImportIssue = "import_config_invalid"
	NoNodes             ImportIssue = "subscription_empty"
	NeedsFullConfig     ImportIssue = "import_full_required"
	IgnoredLines        ImportIssue = "import_skipped_lines"
)

type ImportReport struct {
	Nodes    []ParsedProxy
	Warnings []ImportIssue
	Issue    ImportIssue
}

func classifyDocument(text string, failed bool) ImportIssue {
	if text == "" {
		return EmptyText
	}
	if strings.HasPrefix(text, "[Interface]") || strings.HasPrefix(text, "[Peer]") {
		if failed {
			return IncompleteWireGuard
		}
		return ""
	}
	if (strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[")) && !json.Valid([]byte(text)) {
		return InvalidJSON
	}
	if failed {
		if strings.Contains(text, "[Interface]") || strings.Contains(text, "[Peer]") || strings.Contains(strings.ToLower(text), "wireguard") {
			return IncompleteWireGuard
		}
		return InvalidConfig
	}
	return ""
}

func InvalidDocument(raw string, cause error) error {
	issue := DocumentFailure(raw)
	var rule *subscription.RouteRuleError
	if errors.As(cause, &rule) {
		return fmt.Errorf("sing-box route rule #%d: %w", rule.Number, issue)
	}
	var peer *subscription.WireGuardPeerError
	if errors.As(cause, &peer) {
		return fmt.Errorf("WireGuard peer %d: %w", peer.Number, IncompleteWireGuard)
	}
	return issue
}

func DocumentFailure(raw string) ImportIssue {
	return classifyDocument(subscription.DecodeEnvelope(raw), true)
}

// InspectContent shares diagnostics between a manual import and a fetch.
// A feed with providers but no direct nodes may still be a valid full config.
// The caller owns that decision, not the node parser.
func InspectContent(raw string, nodesOnly bool) ImportReport {
	return inspectDecoded(subscription.DecodeEnvelope(raw), nodesOnly)
}

func inspectDecoded(text string, nodesOnly bool) ImportReport {
	if issue := classifyDocument(text, false); issue != "" {
		return ImportReport{Issue: issue}
	}
	nodes, err := parseSubscriptionContent(text, nodesOnly)
	if err != nil {
		return ImportReport{Issue: classifyDocument(text, true)}
	}
	if len(nodes) == 0 {
		if strings.Contains(text, "[Interface]") || strings.Contains(text, "[Peer]") {
			return ImportReport{Issue: IncompleteWireGuard}
		}
		return ImportReport{Issue: NoNodes}
	}
	report := ImportReport{Nodes: nodes}
	if strings.Contains(text, "://") && !strings.Contains(text, "proxies:") && !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") && !strings.Contains(line, "://") {
				report.Warnings = []ImportIssue{IgnoredLines}
				break
			}
		}
	}
	return report
}
