package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.FailOn != "high" || len(cfg.Ignore) != 0 || len(cfg.DisableRules) != 0 {
		t.Fatalf("unexpected default: %+v", cfg)
	}
}

func TestValidateDefaultsAndFullConfig(t *testing.T) {
	cfg, err := Validate([]byte(`{"ignore":[" dist/** "],"disable_rules":["img"],"fail_on":"low"}`))
	if err == nil {
		// "img" is not a rule id, so this must fail.
		t.Fatalf("expected unknown rule error, got %+v", cfg)
	}
	cfg, err = Validate([]byte(`{"ignore":[" dist/** "],"fail_on":"none"}`))
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.FailOn != "none" || !reflect.DeepEqual(cfg.Ignore, []string{"dist/**"}) || len(cfg.DisableRules) != 0 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	cfg, err = Validate([]byte(`{"disable_rules":["root-user"],"ignore":[],"fail_on":"critical"}`))
	if err != nil || !reflect.DeepEqual(cfg.DisableRules, []string{"root-user"}) || cfg.FailOn != "critical" {
		t.Fatalf("unexpected config: %+v err=%v", cfg, err)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := []string{
		`not json`,
		`[]`,
		`{"ignores":[]}`,
		`{"ignore":"dist"}`,
		`{"ignore":[1]}`,
		`{"ignore":[""]}`,
		`{"disable_rules":"root-user"}`,
		`{"disable_rules":["nope"]}`,
		`{"fail_on":1}`,
		`{"fail_on":"fatal"}`,
		`{"ignore":["a"],"extra":true}`,
	}
	for _, raw := range cases {
		if _, err := Validate([]byte(raw)); err == nil {
			t.Errorf("expected error for %s", raw)
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize(`.\foo\bar\`); got != "foo/bar/" {
		t.Fatalf("Normalize = %q", got)
	}
	if got := Normalize(" ./a/./b "); got != "a/./b" {
		t.Fatalf("Normalize = %q", got)
	}
}

func TestGlobMatch(t *testing.T) {
	positives := [][2]string{
		{"dist/app.yml", "dist"},
		{"dist/app.yml", "dist/**"},
		{"dist/app.yml", "dist/*"},
		{"a/b/Dockerfile", "**/Dockerfile"},
		{"Dockerfile.dev", "Dockerfile.*"},
		{"compose.yaml", "compose.????"},
		{"./dist/app.yml", "./dist"},
	}
	for _, pair := range positives {
		if !GlobMatch(pair[0], pair[1]) {
			t.Errorf("GlobMatch(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	negatives := [][2]string{
		{"src/app.yml", "dist"},
		{"src/app.yml", "dist/**"},
		{"src/app.yml", ""},
		{"application.yml", "app.yml"},
	}
	for _, pair := range negatives {
		if GlobMatch(pair[0], pair[1]) {
			t.Errorf("GlobMatch(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}

func TestIsIgnored(t *testing.T) {
	if !IsIgnored("examples/foo/Dockerfile", []string{"examples/**"}) {
		t.Fatal("expected ignored")
	}
	if IsIgnored("src/Dockerfile", []string{"examples/**", "*.md"}) {
		t.Fatal("expected not ignored")
	}
}

func TestLoadDefaultAndDiscovery(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load("", dir)
	if err != nil || cfg.FailOn != "high" {
		t.Fatalf("Load default: %+v err=%v", cfg, err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"fail_on":"medium","disable_rules":["compose-root-user"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load("", dir)
	if err != nil || cfg.FailOn != "medium" || !reflect.DeepEqual(cfg.DisableRules, []string{"compose-root-user"}) {
		t.Fatalf("Load discovered: %+v err=%v", cfg, err)
	}
	explicit := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(explicit, []byte(`{"fail_on":"none"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(explicit, dir)
	if err != nil || cfg.FailOn != "none" {
		t.Fatalf("Load explicit: %+v err=%v", cfg, err)
	}
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "missing.json"), dir); err == nil {
		t.Fatal("expected missing explicit config error")
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{bad`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("", dir); err == nil {
		t.Fatal("expected invalid discovered config error")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"fail_on":"fatal"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad, dir); err == nil {
		t.Fatal("expected invalid explicit config error")
	}
}
