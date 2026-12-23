package appbundle

import "errors"

// LocalToolStatus never infers consent from a loopback address. Without a
// claim, syncMacTool returns before opening a user's configuration file.
type LocalToolStatus struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Target string `json:"target,omitempty"`
}

func LocalToolStatuses(dataDir string, currentPort int) []LocalToolStatus {
	out := make([]LocalToolStatus, 0, len(macTools))
	expected := (&toolClaim{Port: currentPort}).target()
	for _, id := range []string{"git", "npm_pnpm", "python_uv", "cargo_go"} {
		target, err := syncMacTool(id, dataDir, inspectTool, 0)
		status := LocalToolStatus{ID: id, State: "off"}
		switch {
		case errors.Is(err, errToolChanged):
			status.State = "changed"
		case err != nil:
			status.State = "paused"
		case target != "" && target != expected:
			status.State, status.Target = "stale", target
		case target != "":
			status.State, status.Target = "managed", target
		}
		out = append(out, status)
	}
	return out
}
