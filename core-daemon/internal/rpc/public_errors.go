package rpc

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// Shared with the Rust boundary. No free-form arguments, URLs, host names,
// provider messages or configuration fragments are part of this contract.
//
//go:embed public_errors.json
var publicSchema []byte

type issueSpec struct {
	Certainty string `json:"certainty"`
	Retryable bool   `json:"retryable"`
	Arguments string `json:"arguments"`
}

var issueCatalog = func() map[string]issueSpec {
	var schema map[string]issueSpec
	if err := json.Unmarshal(publicSchema, &schema); err != nil {
		panic(err)
	}
	return schema
}()

type publicIssue struct {
	Code       string `json:"code"`
	Certainty  string `json:"certainty"`
	Retryable  bool   `json:"retryable"`
	Controller string `json:"controller,omitempty"`
	Port       int    `json:"port,omitempty"`
}

func newIssue(code, controller string, port int) publicIssue {
	spec, ok := issueCatalog[code]
	wantsPort := spec.Arguments == "port" || spec.Arguments == "controllerPort"
	wantsKind := spec.Arguments == "controller" || spec.Arguments == "controllerPort"
	if !ok || (wantsKind && controller != "native" && controller != "clash") || (!wantsKind && controller != "") ||
		(wantsPort && (port < 1 || port > 65535)) || (!wantsPort && port != 0) {
		return publicIssue{Code: "operation_failed", Certainty: "unknown"}
	}
	return publicIssue{code, spec.Certainty, spec.Retryable, controller, port}
}

// Keep positional messages only for older desktop clients.
func (d publicIssue) legacy() string {
	code := d.Code
	if d.Controller != "" {
		code += ":" + d.Controller
	}
	if d.Port != 0 {
		return fmt.Sprintf("%s:%d", code, d.Port)
	}
	if d.Code == "controller_host_unavailable" {
		return code + ":unavailable"
	}
	return code
}

type issueError struct {
	detail publicIssue
	cause  error
}

func (e *issueError) Error() string { return e.detail.legacy() }
func (e *issueError) Unwrap() error { return e.cause }
func portProblem(code, controller string, port int, cause error) error {
	return &issueError{newIssue(code, controller, port), cause}
}

var errLocalPortNotReady = errors.New("local_port_not_ready")

func publicProblem(err error) publicIssue {
	// A failed rollback or completed remote write takes priority over its inner error.
	for _, known := range []error{errUploadReceipt, errSelectionRecovery, errLocalPortNotReady, errMacStartCancelled, errMacProbeCancelled, engine.ErrEgressTimeout, engine.ErrEgressLimited, engine.ErrEgressUnavailable} {
		if errors.Is(err, known) {
			return newIssue(known.Error(), "", 0)
		}
	}
	var typed *issueError
	if errors.As(err, &typed) {
		return typed.detail
	}
	var issue parser.ImportIssue
	if errors.As(err, &issue) {
		return newIssue(string(issue), "", 0)
	}
	switch {
	case errors.Is(err, store.ErrStagedRevisionConflict):
		return newIssue("configuration_changed", "", 0)
	case errors.Is(err, store.ErrReferenced):
		return newIssue("configuration_referenced", "", 0)
	case errors.Is(err, context.DeadlineExceeded):
		return newIssue("operation_timeout", "", 0)
	case errors.Is(err, context.Canceled):
		return newIssue("operation_cancelled", "", 0)
	}
	code := err.Error()
	switch code {
	case "this node cannot be exported as a portable share link":
		code = "profile_not_portable"
	case "group changed; reopen the editor", "group no longer exists":
		code = "group_changed"
	default:
		// Legacy core services may append private diagnostics. Never return them.
		prefix, _, ok := strings.Cut(code, ":")
		if ok && strings.HasPrefix(prefix, "mac_") {
			code = prefix
		}
	}
	return newIssue(code, "", 0)
}

func rpcFailure(err error) *RPCError {
	d := publicProblem(err)
	return &RPCError{Code: -32000, Message: d.legacy(), Data: &d}
}

func ruleConflict() error {
	return &issueError{newIssue("rule_set_stale", "", 0), store.ErrStagedRevisionConflict}
}
