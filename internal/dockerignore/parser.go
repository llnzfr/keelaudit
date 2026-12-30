// Package dockerignore parses .dockerignore pattern files.
package dockerignore

import "strings"

// File holds the non-comment patterns of a .dockerignore file.
type File struct {
	Patterns []string
}

// Parse extracts non-empty, non-comment patterns.
func Parse(content string) *File {
	file := &File{}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		file.Patterns = append(file.Patterns, trimmed)
	}
	return file
}

func cleanPattern(pattern string) (string, bool) {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	if strings.HasPrefix(trimmed, "!") {
		return "", false
	}
	return strings.Trim(trimmed, "/"), true
}

// IgnoresGit reports whether a pattern excludes the .git directory.
func (f *File) IgnoresGit() bool {
	for _, raw := range f.Patterns {
		p, ok := cleanPattern(raw)
		if !ok {
			continue
		}
		switch p {
		case ".git", ".git/*", ".git/**", "**/.git", "**/.git/*", "**/.git/**", "*/.git", "*/.git/**":
			return true
		}
	}
	return false
}

// IgnoresEnv reports whether a pattern excludes .env files.
func (f *File) IgnoresEnv() bool {
	for _, raw := range f.Patterns {
		p, ok := cleanPattern(raw)
		if !ok {
			continue
		}
		switch p {
		case ".env", ".env*", ".env.*", "*.env", "**/.env", "**/.env*", "**/*.env", "**/.env.*":
			return true
		}
	}
	return false
}
