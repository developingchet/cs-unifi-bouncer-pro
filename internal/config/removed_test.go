package config

import (
	"slices"
	"testing"
)

func TestLoadRefusesRenamedSettings(t *testing.T) {
	for _, s := range renamedSettings {
		t.Run(s.old, func(t *testing.T) {
			_, err := loadWith(t, map[string]string{s.old: "1"})
			if want := s.old + " is no longer supported; use " + s.current; err == nil || err.Error() != want {
				t.Errorf("err = %v, want %q", err, want)
			}
			if _, err := loadWith(t, map[string]string{s.old: ""}); err != nil {
				t.Errorf("a blank value was refused: %v", err)
			}
		})
	}
}

func TestLoadWarnsAboutIgnoredSettings(t *testing.T) {
	for _, name := range ignoredSettings {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadWith(t, map[string]string{name: "5"})
			if err != nil {
				t.Fatal(err)
			}
			if want := name + " has no effect; remove it"; !slices.Contains(cfg.DeprecationWarnings, want) {
				t.Errorf("warnings = %q, want %q", cfg.DeprecationWarnings, want)
			}
		})
	}
}
