// Package executor runs workflow instances near the resources they
// protect (spec §9.6): it leases tasks from the server, enforces its own
// local limits, revokes at each grant's deadline on its own clock, and
// reconciles what is installed against the server's active grants.
package executor

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/deweysasser/authority-service/internal/workflow"
)

// Config is the executor's local configuration. It holds the secrets
// (CA keys, host credentials) by path; the server never sees them.
type Config struct {
	Server            string                    `yaml:"server"`
	TokenFile         string                    `yaml:"token_file"`
	ReconcileInterval time.Duration             `yaml:"reconcile_interval"`
	Instances         map[string]InstanceConfig `yaml:"instances"`
}

// InstanceConfig configures one workflow instance.
type InstanceConfig struct {
	Type string `yaml:"type"`
	// MaxDuration is a hard local limit: a task whose validity runs longer
	// is refused, whatever the server says.
	MaxDuration time.Duration `yaml:"max_duration"`
	// Config is the type-specific section.
	Config yaml.Node `yaml:"config"`
	// Evidence, when set, makes the instance act only on approvals it
	// verifies itself (spec §9.6), whatever the server says.
	Evidence *EvidenceConfig `yaml:"evidence"`
}

// LoadConfig reads and checks a config file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied config path
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytesReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.ReconcileInterval <= 0 {
		c.ReconcileInterval = 5 * time.Minute
	}
	if len(c.Instances) == 0 {
		return nil, fmt.Errorf("%s: no instances", path)
	}
	for name, in := range c.Instances {
		if in.MaxDuration <= 0 {
			return nil, fmt.Errorf("instance %s: max_duration is required (a hard local limit)", name)
		}
		if _, ok := workflow.BuiltIn[in.Type]; !ok {
			return nil, fmt.Errorf("instance %s: unknown type %q", name, in.Type)
		}
		if ev := in.Evidence; ev != nil && (ev.Issuer == "" || ev.ClientID == "") {
			return nil, fmt.Errorf("instance %s: evidence needs issuer and client_id", name)
		}
	}
	return &c, nil
}

// Build constructs the configured instances.
func (c *Config) Build(stateDir string, now func() time.Time) (map[string]workflow.Type, error) {
	out := map[string]workflow.Type{}
	for name, in := range c.Instances {
		dir := instanceDir(stateDir, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		node := in.Config
		t, err := workflow.New(in.Type, workflow.Env{Instance: name, StateDir: dir, Now: now,
			Decode: func(v any) error {
				if node.Kind == 0 {
					return nil
				}
				return node.Decode(v)
			}})
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}
