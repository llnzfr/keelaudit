package dockerignore

import (
	"reflect"
	"testing"
)

func TestParseSkipsBlanksAndComments(t *testing.T) {
	file := Parse("# comment\n\n.git\n  node_modules  \n*.log\n")
	want := []string{".git", "node_modules", "*.log"}
	if !reflect.DeepEqual(file.Patterns, want) {
		t.Fatalf("patterns = %#v, want %#v", file.Patterns, want)
	}
}

func TestIgnoresGit(t *testing.T) {
	positives := []string{".git", ".git/", "/.git", ".git/**", "**/.git", "**/.git/**", ".git/*"}
	for _, pattern := range positives {
		if !Parse(pattern).IgnoresGit() {
			t.Errorf("%q should ignore .git", pattern)
		}
	}
	negatives := []string{"", "# .git\nnode_modules", "!.git", ".github", "my.git", "sub/.git/config"}
	for _, pattern := range negatives {
		if Parse(pattern).IgnoresGit() {
			t.Errorf("%q should not ignore .git", pattern)
		}
	}
}

func TestIgnoresEnv(t *testing.T) {
	positives := []string{".env", ".env*", ".env.*", "*.env", "**/.env", "**/.env*", "/.env"}
	for _, pattern := range positives {
		if !Parse(pattern).IgnoresEnv() {
			t.Errorf("%q should ignore .env files", pattern)
		}
	}
	negatives := []string{"", "environment.txt", "*.env.example.txt", "!.env"}
	for _, pattern := range negatives {
		if Parse(pattern).IgnoresEnv() {
			t.Errorf("%q should not ignore .env files", pattern)
		}
	}
}

func TestNegatedAndCommentPatternsDoNotCount(t *testing.T) {
	file := Parse("!.git\n# .env\n")
	if file.IgnoresGit() || file.IgnoresEnv() {
		t.Fatal("negated or commented patterns should not count")
	}
}
