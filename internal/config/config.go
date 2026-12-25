package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

// Config mirrors CLI defaults so scans can be repeated from a file.
// CLI flags always win over the config file.
type Config struct {
	Ports        string `yaml:"ports,omitempty"`
	PortRange    string `yaml:"port_range,omitempty"`
	Timeout      int    `yaml:"timeout,omitempty"`
	Concurrency  int    `yaml:"concurrency,omitempty"`
	Workers      int    `yaml:"workers,omitempty"`
	MaxHosts     int    `yaml:"max_hosts,omitempty"`
	UserAgent    string `yaml:"user_agent,omitempty"`
	Active       bool   `yaml:"active,omitempty"`
	Deep         bool   `yaml:"deep,omitempty"`
	ExcludeCIDR  string `yaml:"exclude_cidr,omitempty"`
	ExcludeHost  string `yaml:"exclude_host,omitempty"`
	TokenBudget  int    `yaml:"token_budget,omitempty"`
	Fingerprints string `yaml:"fingerprints,omitempty"`
	Format       string `yaml:"format,omitempty"`
}

// Load reads an optional config file; missing file yields an empty config.
func Load(path string) (*Config, error) {
	c := &Config{}
	if path == "" {
		return c, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, err
	}
	return c, nil
}
