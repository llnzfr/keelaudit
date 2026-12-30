// Package compose parses a practical subset of docker-compose YAML.
//
// It supports block mappings, block lists, "- key: value" list items, quoted
// scalars, inline comments and simple flow lists. Tabs in indentation, flow
// mappings and anchors/aliases are not supported; the scanner records parse
// errors as skipped files instead of guessing.
package compose

import (
	"errors"
	"fmt"
	"strings"
)

// Kind is the node kind.
type Kind int

const (
	// KindMap is a mapping node.
	KindMap Kind = iota
	// KindList is a list node.
	KindList
	// KindScalar is a scalar node.
	KindScalar
)

// Node is a parsed YAML value.
type Node struct {
	Kind   Kind
	Map    map[string]*Node
	Keys   []string
	List   []*Node
	Scalar string
	Line   int
}

// Service is one entry under services:.
type Service struct {
	Name string
	Line int
	Node *Node
}

// File is a parsed Compose file.
type File struct {
	Services []Service
}

func scalarNode(value string, line int) *Node {
	return &Node{Kind: KindScalar, Scalar: value, Line: line}
}

// Get returns a mapping child by key, or nil.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != KindMap {
		return nil
	}
	return n.Map[key]
}

// ScalarValue returns the scalar text, or "".
func (n *Node) ScalarValue() string {
	if n == nil || n.Kind != KindScalar {
		return ""
	}
	return n.Scalar
}

// Values returns scalar values of a scalar or list node.
func (n *Node) Values() []string {
	if n == nil {
		return nil
	}
	if n.Kind == KindScalar {
		return []string{n.Scalar}
	}
	if n.Kind == KindList {
		values := make([]string, 0, len(n.List))
		for _, child := range n.List {
			if child != nil && child.Kind == KindScalar {
				values = append(values, child.Scalar)
			}
		}
		return values
	}
	return nil
}

// BoolValue parses common YAML booleans.
func (n *Node) BoolValue() (bool, bool) {
	if n == nil || n.Kind != KindScalar {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(n.Scalar)) {
	case "true", "yes", "on", "1":
		return true, true
	case "false", "no", "off", "0":
		return false, true
	}
	return false, false
}

type rawLine struct {
	indent int
	text   string
	num    int
}

func stripComment(input string) string {
	var builder strings.Builder
	var quote byte
	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote != 0 {
			builder.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(input) {
				i++
				builder.WriteByte(input[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			builder.WriteByte(c)
			continue
		}
		if c == '#' && (i == 0 || input[i-1] == ' ' || input[i-1] == '\t') {
			break
		}
		builder.WriteByte(c)
	}
	return strings.TrimRight(builder.String(), " \t")
}

func splitKeyValue(text string) (string, string, bool) {
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(text) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ':' && (i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t') {
			key := strings.TrimSpace(text[:i])
			if key == "" {
				return "", "", false
			}
			return key, strings.TrimSpace(text[i+1:]), true
		}
	}
	return "", "", false
}

func isListItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ") || strings.HasPrefix(text, "-\t")
}

func isMappingKey(key string) bool {
	if key == "" {
		return false
	}
	for _, r := range key {
		if r == '_' || r == '-' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func unquote(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		if value[0] == '"' && value[len(value)-1] == '"' {
			inner := value[1 : len(value)-1]
			inner = strings.ReplaceAll(inner, `\"`, `"`)
			inner = strings.ReplaceAll(inner, `\\`, `\`)
			return inner
		}
		if value[0] == '\'' && value[len(value)-1] == '\'' {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func splitFlow(input string) []string {
	var parts []string
	var quote byte
	start := 0
	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ',' {
			parts = append(parts, input[start:i])
			start = i + 1
		}
	}
	parts = append(parts, input[start:])
	return parts
}

func parseInlineValue(value string, line int) *Node {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		inner := strings.TrimSpace(value[1 : len(value)-1])
		list := &Node{Kind: KindList, Line: line}
		if inner == "" {
			return list
		}
		for _, part := range splitFlow(inner) {
			list.List = append(list.List, scalarNode(unquote(part), line))
		}
		return list
	}
	if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
		inner := strings.TrimSpace(value[1 : len(value)-1])
		if inner == "" {
			return &Node{Kind: KindMap, Map: map[string]*Node{}, Keys: []string{}, Line: line}
		}
	}
	return scalarNode(unquote(value), line)
}

type parser struct {
	lines []rawLine
	pos   int
}

func (p *parser) parseBlock(indent int) (*Node, error) {
	if p.pos >= len(p.lines) {
		return scalarNode("", 0), nil
	}
	line := p.lines[p.pos]
	if line.indent != indent {
		return nil, fmt.Errorf("line %d: unexpected indentation", line.num)
	}
	if isListItem(line.text) {
		return p.parseList(indent)
	}
	return p.parseMap(indent)
}

func (p *parser) parseMap(indent int) (*Node, error) {
	node := &Node{Kind: KindMap, Map: map[string]*Node{}, Keys: []string{}, Line: p.lines[p.pos].num}
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, fmt.Errorf("line %d: unexpected indentation", line.num)
		}
		if isListItem(line.text) {
			break
		}
		key, rest, ok := splitKeyValue(line.text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected key: value", line.num)
		}
		key = unquote(key)
		p.pos++
		var child *Node
		if rest == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				parsed, err := p.parseBlock(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				child = parsed
			} else {
				child = scalarNode("", line.num)
			}
		} else {
			child = parseInlineValue(rest, line.num)
		}
		child.Line = line.num
		if _, exists := node.Map[key]; !exists {
			node.Keys = append(node.Keys, key)
		}
		node.Map[key] = child
	}
	return node, nil
}

func (p *parser) parseList(indent int) (*Node, error) {
	node := &Node{Kind: KindList, Line: p.lines[p.pos].num}
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, fmt.Errorf("line %d: unexpected indentation", line.num)
		}
		if !isListItem(line.text) {
			break
		}
		itemText := strings.TrimSpace(line.text[1:])
		p.pos++
		if itemText == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				child, err := p.parseBlock(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				node.List = append(node.List, child)
			} else {
				node.List = append(node.List, scalarNode("", line.num))
			}
			continue
		}
		if key, rest, ok := splitKeyValue(itemText); ok && isMappingKey(key) {
			mapping := &Node{Kind: KindMap, Map: map[string]*Node{}, Keys: []string{}, Line: line.num}
			var child *Node
			if rest == "" {
				if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
					parsed, err := p.parseBlock(p.lines[p.pos].indent)
					if err != nil {
						return nil, err
					}
					child = parsed
				} else {
					child = scalarNode("", line.num)
				}
			} else {
				child = parseInlineValue(rest, line.num)
			}
			child.Line = line.num
			mapping.Map[key] = child
			mapping.Keys = append(mapping.Keys, key)
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent && !isListItem(p.lines[p.pos].text) {
				extra, err := p.parseMap(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				for _, extraKey := range extra.Keys {
					if _, exists := mapping.Map[extraKey]; !exists {
						mapping.Keys = append(mapping.Keys, extraKey)
					}
					mapping.Map[extraKey] = extra.Map[extraKey]
				}
			}
			node.List = append(node.List, mapping)
			continue
		}
		node.List = append(node.List, parseInlineValue(itemText, line.num))
	}
	return node, nil
}

// Parse parses YAML text and extracts the services mapping.
func Parse(content string) (*File, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	rawLines := strings.Split(normalized, "\n")
	var lines []rawLine
	for i, raw := range rawLines {
		leading := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
		if strings.Contains(leading, "\t") {
			return nil, fmt.Errorf("line %d: tab indentation is not supported", i+1)
		}
		stripped := stripComment(raw)
		if strings.TrimSpace(stripped) == "" {
			continue
		}
		trimmed := strings.TrimSpace(stripped)
		if trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := 0
		for indent < len(stripped) && stripped[indent] == ' ' {
			indent++
		}
		lines = append(lines, rawLine{indent: indent, text: trimmed, num: i + 1})
	}
	if len(lines) == 0 {
		return nil, errors.New("empty compose file")
	}
	p := &parser{lines: lines}
	if lines[0].indent != 0 {
		return nil, fmt.Errorf("line %d: top-level mapping must start at column 0", lines[0].num)
	}
	root, err := p.parseBlock(0)
	if err != nil {
		return nil, err
	}
	if p.pos != len(lines) {
		return nil, fmt.Errorf("line %d: unexpected content", lines[p.pos].num)
	}
	if root.Kind != KindMap {
		return nil, errors.New("compose file must be a mapping")
	}
	servicesNode := root.Get("services")
	if servicesNode == nil || servicesNode.Kind != KindMap {
		return nil, errors.New("missing services mapping")
	}
	file := &File{}
	for _, name := range servicesNode.Keys {
		serviceNode := servicesNode.Map[name]
		if serviceNode == nil || serviceNode.Kind != KindMap {
			continue
		}
		file.Services = append(file.Services, Service{Name: name, Line: serviceNode.Line, Node: serviceNode})
	}
	return file, nil
}
