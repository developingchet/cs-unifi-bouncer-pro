package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Docker's --env-file and systemd's EnvironmentFile= make a comment behind a
// value part of the value, so .env.example has none, not even on the examples
// a reader uncomments.
func TestEnvExampleValuesHaveNoTrailingComment(t *testing.T) {
	data, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	setting := regexp.MustCompile(`^(# ?)?[A-Z][A-Z0-9_]*=.*\s#`)
	for i, line := range strings.Split(string(data), "\n") {
		if setting.MatchString(line) {
			t.Errorf(".env.example:%d has a comment behind the value: %s", i+1, strings.TrimSpace(line))
		}
	}
}
