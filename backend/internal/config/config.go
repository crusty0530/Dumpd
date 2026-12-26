package config

import (
	"fmt"
	"strings"
	"time"
)

// Default values
const (
	DefaultPort            = "8080"
	DefaultIdleTimeout     = 24 * time.Hour
	DefaultAbsoluteTimeout = 7 * 24 * time.Hour
)

// Enviroment values
const (
	envDatabaseURL = "DATABASE_URL"
	envPort        = "PORT"
)

// Config holds settings the server runs with
type Config struct {
	Port            string
	DatabaseURL     string
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	SecureCookies   bool
}

// InvalidConfigError lists every missing environment variable.
type InvalidConfigError struct {
	MissingKeys []string
}

// Error makes *InvalidConfigError satisfy the error interface.
func (e *InvalidConfigError) Error() string {
	return fmt.Sprintf("missing required environment variables: %s", strings.Join(e.MissingKeys, ", "))
}

// Load reads the environment variables
func Load(lookup func(string) string) (Config, error) {
	config := Config{Port: lookup(envPort),
		DatabaseURL:     lookup(envDatabaseURL),
		IdleTimeout:     DefaultIdleTimeout,
		AbsoluteTimeout: DefaultAbsoluteTimeout,
		SecureCookies:   false}

	var missingKeys []string

	if config.Port == "" {
		config.Port = DefaultPort
	}

	if config.DatabaseURL == "" {
		missingKeys = append(missingKeys, envDatabaseURL)
	}

	if len(missingKeys) != 0 {
		return Config{}, &InvalidConfigError{MissingKeys: missingKeys}
	}

	return config, nil
}
