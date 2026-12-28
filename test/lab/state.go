package lab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// state holds what the lab needs to use the servers again. It contains tokens
// and keys, so the files are private and the directory is not in Git.
type state struct {
	Networks map[string]networkState `json:"networks"`
}

type networkState struct {
	Token     string `json:"token"`
	AccountID string `json:"accountId"`
	SetupKey  string `json:"setupKey"`
}

func (l *Lab) stateDir() string { return filepath.Join(l.root, stateDirName) }

// writePrivate writes a file that only the owner can read.
func (l *Lab) writePrivate(name string, data []byte) (string, error) {
	if err := os.MkdirAll(l.stateDir(), 0o700); err != nil {
		return "", fmt.Errorf("create state directory: %w", err)
	}
	path := filepath.Join(l.stateDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", name, err)
	}
	return path, nil
}

func (l *Lab) saveState(st state) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode lab state: %w", err)
	}
	_, err = l.writePrivate("state.json", data)
	return err
}

func (l *Lab) networkState(n Network) (networkState, error) {
	data, err := os.ReadFile(filepath.Join(l.stateDir(), "state.json"))
	if err != nil {
		return networkState{}, fmt.Errorf("read lab state (is the lab up?): %w", err)
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return networkState{}, fmt.Errorf("decode lab state: %w", err)
	}
	ns, ok := st.Networks[n.Name]
	if !ok {
		return networkState{}, fmt.Errorf("no network %q in the lab state", n.Name)
	}
	return ns, nil
}
