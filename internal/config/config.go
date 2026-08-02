package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type ClientConfig struct {
	Server struct {
		Address string `yaml:"address"`
		SNI     string `yaml:"sni"`
	} `yaml:"server"`
	Auth struct {
		PrivateKey      string `yaml:"private_key"`
		ServerPublicKey string `yaml:"server_public_key"`
	} `yaml:"auth"`
	Listen struct {
		SOCKS5 string `yaml:"socks5"`
	} `yaml:"listen"`
	TLS struct {
		Fingerprint string `yaml:"fingerprint"`
		Insecure    bool   `yaml:"insecure"`
	} `yaml:"tls"`
	DNS struct {
		DOH string `yaml:"doh"`
	} `yaml:"dns"`
	Padding  PaddingConfig `yaml:"padding"`
	Timeouts TimeoutConfig `yaml:"timeouts"`
	Routing  RoutingConfig `yaml:"routing"`
}

type RoutingConfig struct {
	Mode   string       `yaml:"mode"`
	Proxy  RoutingRules `yaml:"proxy"`
	Direct RoutingRules `yaml:"direct"`
}

type RoutingRules struct {
	Domains     []string `yaml:"domains"`
	DomainLists []string `yaml:"domain_lists"`
	GeoIPLists  []string `yaml:"geoip_lists"`
}

type ServerConfig struct {
	Listen struct {
		Address string `yaml:"address"`
	} `yaml:"listen"`
	Auth struct {
		PrivateKey string        `yaml:"private_key"`
		Clients    []ClientEntry `yaml:"clients"`
	} `yaml:"auth"`
	Padding   PaddingConfig   `yaml:"padding"`
	Timeouts  TimeoutConfig   `yaml:"timeouts"`
	RateLimit RateLimitConfig `yaml:"rate_limit"`
}

type ClientEntry struct {
	Name string `yaml:"name"`
	Key  string `yaml:"key"`
}

type PaddingConfig struct {
	Min int `yaml:"min"`
	Max int `yaml:"max"`
}

type TimeoutConfig struct {
	ConnectSeconds int `yaml:"connect_seconds"`
	IdleSeconds    int `yaml:"idle_seconds"`
}

type RateLimitConfig struct {
	MaxStreamsPerIP int `yaml:"max_streams_per_ip"`
}

func LoadClient(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return ParseClient(data)
}

func ParseClient(data []byte) (*ClientConfig, error) {
	var cfg ClientConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Listen.SOCKS5 == "" {
		cfg.Listen.SOCKS5 = "127.0.0.1:1080"
	}
	switch cfg.TLS.Fingerprint {
	case "", "chrome", "firefox":
	default:
		return nil, fmt.Errorf("tls.fingerprint: unknown fingerprint %q (chrome, firefox)", cfg.TLS.Fingerprint)
	}
	if cfg.TLS.Fingerprint == "" {
		cfg.TLS.Fingerprint = "chrome"
	}
	setTrafficDefaults(&cfg.Padding, &cfg.Timeouts)
	if cfg.Padding.Min > cfg.Padding.Max {
		return nil, fmt.Errorf("padding: min (%d) exceeds max (%d)", cfg.Padding.Min, cfg.Padding.Max)
	}
	if cfg.Timeouts.ConnectSeconds < 0 || cfg.Timeouts.IdleSeconds < 0 {
		return nil, fmt.Errorf("timeouts: negative values")
	}
	if cfg.Routing.Mode == "" {
		cfg.Routing.Mode = "proxy-except-direct"
	}
	return &cfg, nil
}

func setTrafficDefaults(p *PaddingConfig, t *TimeoutConfig) {
	if p.Min == 0 {
		p.Min = 16
	}
	if p.Max == 0 {
		p.Max = 256
	}
	if t.ConnectSeconds == 0 {
		t.ConnectSeconds = 10
	}
	if t.IdleSeconds == 0 {
		t.IdleSeconds = 300
	}
}

func LoadServer(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Listen.Address == "" {
		cfg.Listen.Address = "127.0.0.1:8443"
	}
	setTrafficDefaults(&cfg.Padding, &cfg.Timeouts)
	if cfg.Padding.Min > cfg.Padding.Max {
		return nil, fmt.Errorf("padding: min (%d) exceeds max (%d)", cfg.Padding.Min, cfg.Padding.Max)
	}
	if cfg.Timeouts.ConnectSeconds < 0 || cfg.Timeouts.IdleSeconds < 0 {
		return nil, fmt.Errorf("timeouts: negative values")
	}
	if cfg.RateLimit.MaxStreamsPerIP < 0 {
		return nil, fmt.Errorf("rate_limit.max_streams_per_ip: negative value")
	}
	if cfg.RateLimit.MaxStreamsPerIP == 0 {
		cfg.RateLimit.MaxStreamsPerIP = 64
	}
	return &cfg, nil
}
