// Package dockerfile parses Dockerfiles into stages and instructions.
package dockerfile

import (
	"fmt"
	"regexp"
	"strings"
)

// Instruction is one logical Dockerfile instruction.
type Instruction struct {
	Name  string
	Args  string
	Line  int
	Flags map[string]string
}

// Stage is one FROM ... AS ... block.
type Stage struct {
	Index        int
	BaseImage    string
	Alias        string
	From         Instruction
	Instructions []Instruction
}

// File is a parsed Dockerfile.
type File struct {
	Stages []Stage
}

var flagPattern = regexp.MustCompile(`^--([A-Za-z0-9-]+)(?:=(.*))?$`)

func splitInstruction(line string) (string, string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	idx := strings.IndexAny(line, " \t")
	if idx == -1 {
		return line, ""
	}
	return line[:idx], strings.TrimSpace(line[idx:])
}

func parseFlags(args string) (map[string]string, string) {
	flags := map[string]string{}
	rest := strings.TrimSpace(args)
	for rest != "" {
		idx := strings.IndexAny(rest, " \t")
		token := rest
		remainder := ""
		if idx != -1 {
			token = rest[:idx]
			remainder = strings.TrimSpace(rest[idx:])
		}
		match := flagPattern.FindStringSubmatch(token)
		if match == nil {
			break
		}
		value := ""
		if len(match) > 2 {
			value = strings.Trim(match[2], `"'`)
		}
		flags[match[1]] = value
		rest = remainder
	}
	return flags, rest
}

// Parse reads Dockerfile text, joining backslash continuations and skipping comments.
func Parse(content string) (*File, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	type logicalLine struct {
		text string
		line int
	}
	var logical []logicalLine
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		start := i + 1
		var builder strings.Builder
		builder.WriteString(strings.TrimRight(raw, " \t"))
		for {
			current := strings.TrimRight(builder.String(), " \t")
			if !strings.HasSuffix(current, "\\") {
				break
			}
			builder.Reset()
			builder.WriteString(strings.TrimRight(strings.TrimSuffix(current, "\\"), " \t"))
			j := i + 1
			for j < len(lines) {
				nextTrimmed := strings.TrimSpace(lines[j])
				if nextTrimmed == "" || strings.HasPrefix(nextTrimmed, "#") {
					j++
					continue
				}
				break
			}
			if j >= len(lines) {
				i = j
				break
			}
			builder.WriteString(" ")
			builder.WriteString(strings.TrimLeft(lines[j], " \t"))
			i = j
		}
		logical = append(logical, logicalLine{text: strings.TrimSpace(builder.String()), line: start})
	}

	file := &File{}
	for _, entry := range logical {
		name, args := splitInstruction(entry.text)
		if name == "" {
			continue
		}
		upper := strings.ToUpper(name)
		flags, rest := parseFlags(args)
		instr := Instruction{Name: upper, Args: rest, Line: entry.line, Flags: flags}
		if upper == "FROM" {
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				return nil, fmt.Errorf("line %d: FROM requires an image", entry.line)
			}
			alias := ""
			if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
				alias = fields[2]
			}
			file.Stages = append(file.Stages, Stage{
				Index:     len(file.Stages),
				BaseImage: fields[0],
				Alias:     alias,
				From:      instr,
			})
			continue
		}
		if len(file.Stages) == 0 {
			// Global ARG and parser directives before the first FROM are allowed.
			continue
		}
		file.Stages[len(file.Stages)-1].Instructions = append(
			file.Stages[len(file.Stages)-1].Instructions, instr,
		)
	}
	if len(file.Stages) == 0 {
		return nil, fmt.Errorf("no FROM instruction found")
	}
	return file, nil
}

// SplitWords splits a shell-like argument string, respecting single and double quotes.
func SplitWords(input string) []string {
	var words []string
	var builder strings.Builder
	var quote rune
	escaped := false
	inWord := false
	for _, r := range input {
		if escaped {
			builder.WriteRune(r)
			escaped = false
			inWord = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			inWord = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				builder.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			inWord = true
			continue
		}
		if r == ' ' || r == '\t' || r == '\n' {
			if inWord {
				words = append(words, builder.String())
				builder.Reset()
				inWord = false
			}
			continue
		}
		builder.WriteRune(r)
		inWord = true
	}
	if inWord || builder.Len() > 0 {
		words = append(words, builder.String())
	}
	return words
}
