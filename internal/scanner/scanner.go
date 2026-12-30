// Package scanner walks files, parses Dockerfiles, Compose files and
// .dockerignore files, and applies the keelaudit rule set.
package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/llnzfr/keelaudit/internal/compose"
	"github.com/llnzfr/keelaudit/internal/config"
	"github.com/llnzfr/keelaudit/internal/dockerfile"
	"github.com/llnzfr/keelaudit/internal/dockerignore"
	"github.com/llnzfr/keelaudit/internal/model"
	"github.com/llnzfr/keelaudit/internal/rules"
)

const maxFileBytes = 2 * 1024 * 1024

// Options controls one scan run.
type Options struct {
	Paths    []string
	Ignore   []string
	Disabled map[string]bool
}

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
	".venv": true, "venv": true, "dist": true, "build": true, "__pycache__": true,
	".terraform": true,
}

var (
	regexAptInstall = regexp.MustCompile(`(?i)(?:^|&&|;|\|\|)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*apt-get\s+install\b`)
	regexAptClean   = regexp.MustCompile(`(?i)rm\s+-[a-z]*r[a-z]*f?[a-z]*\s+/var/lib/apt/lists`)
	regexAptUpgrade = regexp.MustCompile(`(?i)(?:^|&&|;|\|\|)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*apt-get\s+(?:dist-)?upgrade\b`)
	regexCurlPipe   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash)\b`)
	regexSudo       = regexp.MustCompile(`(?i)\bsudo\b`)
	regexSecretName = regexp.MustCompile(`(?i)(?:^|[_-])(?:password|passwd|secret|token|credential|api[_-]?key|private[_-]?key|access[_-]?key)(?:$|[_-])`)
)

var riskyCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "NET_ADMIN": true, "SYS_PTRACE": true,
	"SYS_MODULE": true, "DAC_OVERRIDE": true, "SYS_RAWIO": true, "MKNOD": true,
}

type targetFile struct {
	absPath string
	root    string
	rel     string
}

type contextInfo struct {
	absDir        string
	root          string
	dockerfileRel string
}

// Classify returns dockerfile, compose, dockerignore or "".
func Classify(name string) string {
	lower := strings.ToLower(name)
	if lower == ".dockerignore" {
		return "dockerignore"
	}
	if lower == "dockerfile" || lower == "containerfile" ||
		strings.HasSuffix(lower, ".dockerfile") ||
		strings.HasPrefix(lower, "dockerfile.") ||
		strings.HasPrefix(lower, "containerfile.") {
		return "dockerfile"
	}
	if lower == "compose.yml" || lower == "compose.yaml" ||
		lower == "docker-compose.yml" || lower == "docker-compose.yaml" {
		return "compose"
	}
	if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") {
		if strings.HasPrefix(lower, "docker-compose.") || strings.HasPrefix(lower, "compose.") {
			return "compose"
		}
	}
	return ""
}

func splitImageRef(ref string) (tag, digest string, hasTag, hasDigest bool) {
	ref = strings.TrimSpace(ref)
	if at := strings.LastIndex(ref, "@"); at >= 0 {
		digest = ref[at+1:]
		hasDigest = digest != ""
		ref = ref[:at]
	}
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		tag = ref[lastColon+1:]
		hasTag = tag != ""
	}
	return tag, digest, hasTag, hasDigest
}

func isRootUser(user string) bool {
	value := strings.TrimSpace(strings.ToLower(user))
	value = strings.Trim(value, `"'`)
	if value == "" {
		return true
	}
	if idx := strings.Index(value, ":"); idx >= 0 {
		value = value[:idx]
	}
	return value == "root" || value == "0"
}

func makeFinding(ruleID, relPath string, line int, evidence, message, key string) model.Finding {
	rule := rules.ByID[ruleID]
	if line < 1 {
		line = 1
	}
	if key == "" {
		key = evidence
	}
	raw := fmt.Sprintf("%s\n%s\n%d\n%s", ruleID, relPath, line, key)
	sum := sha256.Sum256([]byte(raw))
	return model.Finding{
		Rule:        rule.ID,
		Title:       rule.Title,
		Severity:    rule.Severity,
		Category:    rule.Category,
		Path:        relPath,
		Line:        line,
		Column:      1,
		Evidence:    evidence,
		Message:     message,
		Fingerprint: hex.EncodeToString(sum[:])[:16],
	}
}

func addFinding(out *[]model.Finding, ruleID, relPath string, line int, evidence, message string) {
	*out = append(*out, makeFinding(ruleID, relPath, line, evidence, message, ""))
}

func hasSinglePipe(input string) bool {
	for i := 0; i < len(input); i++ {
		if input[i] != '|' {
			continue
		}
		var prev, next byte
		if i > 0 {
			prev = input[i-1]
		}
		if i+1 < len(input) {
			next = input[i+1]
		}
		if prev != '|' && next != '|' {
			return true
		}
	}
	return false
}

func isArchive(name string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func parseEnvAssignments(instr dockerfile.Instruction) [][2]string {
	words := dockerfile.SplitWords(instr.Args)
	var out [][2]string
	if len(words) == 0 {
		return out
	}
	if instr.Name == "ARG" {
		for _, word := range words {
			if idx := strings.Index(word, "="); idx > 0 {
				out = append(out, [2]string{word[:idx], word[idx+1:]})
			}
		}
		return out
	}
	hasEquals := false
	for _, word := range words {
		if strings.Contains(word, "=") {
			hasEquals = true
			break
		}
	}
	if hasEquals {
		for _, word := range words {
			if idx := strings.Index(word, "="); idx > 0 {
				out = append(out, [2]string{word[:idx], word[idx+1:]})
			}
		}
		return out
	}
	if len(words) >= 2 {
		out = append(out, [2]string{words[0], strings.Join(words[1:], " ")})
	}
	return out
}

func auditSecretEnv(instr dockerfile.Instruction, rel string) []model.Finding {
	findings := []model.Finding{}
	for _, pair := range parseEnvAssignments(instr) {
		name := pair[0]
		value := strings.TrimSpace(pair[1])
		lowerName := strings.ToLower(name)
		if strings.HasSuffix(lowerName, "_file") || strings.HasSuffix(lowerName, "_path") {
			continue
		}
		if !regexSecretName.MatchString(name) {
			continue
		}
		if value == "" || strings.Contains(value, "$") {
			continue
		}
		evidence := fmt.Sprintf("%s %s=<redacted>", instr.Name, name)
		message := fmt.Sprintf("Literal secret in %s; use BuildKit secrets (RUN --mount=type=secret) or a runtime secret store instead.", instr.Name)
		addFinding(&findings, "secret-in-env", rel, instr.Line, evidence, message)
	}
	return findings
}

func auditRun(instr dockerfile.Instruction, rel string, pipefailEnabled *bool) []model.Finding {
	findings := []model.Finding{}
	args := instr.Args
	lower := strings.ToLower(args)
	if regexAptInstall.MatchString(args) && !regexAptClean.MatchString(args) {
		addFinding(&findings, "apt-not-clean", rel, instr.Line,
			"RUN apt-get install without cleaning /var/lib/apt/lists",
			"Clean /var/lib/apt/lists in the same RUN after apt-get install (DL3009).")
	}
	if regexAptUpgrade.MatchString(args) {
		addFinding(&findings, "apt-upgrade", rel, instr.Line,
			"RUN apt-get upgrade",
			"Avoid apt-get upgrade in image builds; rebuild from an updated base image.")
	}
	if regexCurlPipe.MatchString(args) {
		addFinding(&findings, "curl-pipe-shell", rel, instr.Line,
			"RUN pipes curl/wget output to a shell",
			"Download and verify remote scripts before executing them; do not pipe them directly to a shell.")
	}
	if regexSudo.MatchString(args) {
		addFinding(&findings, "sudo-usage", rel, instr.Line,
			"RUN uses sudo",
			"Avoid sudo in RUN instructions; switch users with USER and run package tools as root during build.")
	}
	if hasSinglePipe(args) && !*pipefailEnabled && !strings.Contains(lower, "pipefail") {
		addFinding(&findings, "pipefail-missing", rel, instr.Line,
			"RUN pipeline without pipefail",
			"Enable pipefail (SHELL [\"bash\", \"-o\", \"pipefail\", \"-c\"] or set -o pipefail) before using pipelines in RUN (DL4006).")
	}
	return findings
}

func auditAdd(instr dockerfile.Instruction, rel string) []model.Finding {
	findings := []model.Finding{}
	args := strings.TrimSpace(instr.Args)
	var sources []string
	if strings.HasPrefix(args, "[") {
		var arr []string
		if json.Unmarshal([]byte(args), &arr) == nil && len(arr) >= 2 {
			sources = arr[:len(arr)-1]
		}
	}
	if sources == nil {
		fields := dockerfile.SplitWords(args)
		if len(fields) >= 2 {
			sources = fields[:len(fields)-1]
		}
	}
	if len(sources) == 0 {
		return findings
	}
	allowed := false
	for _, src := range sources {
		lower := strings.ToLower(src)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
			strings.HasPrefix(lower, "git@") || isArchive(lower) {
			allowed = true
			break
		}
	}
	if !allowed {
		addFinding(&findings, "add-usage", rel, instr.Line,
			"ADD with local source",
			"Use COPY for local files; keep ADD for remote URLs and tar archive extraction (DL3020).")
	}
	return findings
}

func auditDockerfile(file *dockerfile.File, rel string) []model.Finding {
	findings := []model.Finding{}
	aliases := map[string]bool{}
	pipefailEnabled := false
	for _, stage := range file.Stages {
		baseLower := strings.ToLower(stage.BaseImage)
		baseIsAlias := aliases[baseLower]
		if stage.Alias != "" {
			aliases[strings.ToLower(stage.Alias)] = true
		}
		if !baseIsAlias && baseLower != "scratch" {
			tag, _, hasTag, hasDigest := splitImageRef(stage.BaseImage)
			if !hasDigest {
				if hasTag && strings.EqualFold(tag, "latest") {
					addFinding(&findings, "from-latest", rel, stage.From.Line,
						"FROM "+stage.BaseImage,
						"Base image uses the mutable latest tag; pin a version or digest.")
				} else if !hasTag {
					addFinding(&findings, "from-untagged", rel, stage.From.Line,
						"FROM "+stage.BaseImage,
						"Base image has no tag or digest; pin a specific version.")
				}
			}
		}
		for _, instr := range stage.Instructions {
			switch instr.Name {
			case "SHELL":
				pipefailEnabled = strings.Contains(strings.ToLower(instr.Args), "pipefail")
			case "RUN":
				findings = append(findings, auditRun(instr, rel, &pipefailEnabled)...)
			case "ADD":
				findings = append(findings, auditAdd(instr, rel)...)
			case "ENV", "ARG":
				findings = append(findings, auditSecretEnv(instr, rel)...)
			case "EXPOSE":
				for _, field := range strings.Fields(instr.Args) {
					port := field
					if idx := strings.Index(port, "/"); idx >= 0 {
						port = port[:idx]
					}
					if port == "22" {
						addFinding(&findings, "ssh-port", rel, instr.Line,
							"EXPOSE "+field,
							"Avoid exposing SSH port 22; use docker exec or kubectl exec for debugging.")
						break
					}
				}
			}
		}
	}
	finalStage := file.Stages[len(file.Stages)-1]
	lastUser := ""
	hasUser := false
	hasEntrypoint := false
	for _, instr := range finalStage.Instructions {
		if instr.Name == "USER" {
			lastUser = strings.TrimSpace(strings.Trim(instr.Args, `"'`))
			hasUser = true
		}
		if instr.Name == "CMD" || instr.Name == "ENTRYPOINT" {
			hasEntrypoint = true
		}
	}
	if !hasUser || isRootUser(lastUser) {
		evidence := "final stage has no USER"
		if hasUser {
			evidence = "USER " + lastUser
		}
		addFinding(&findings, "root-user", rel, finalStage.From.Line, evidence,
			"Final stage does not switch to a non-root user; add a non-root USER instruction.")
	}
	if !hasEntrypoint {
		addFinding(&findings, "cmd-missing", rel, finalStage.From.Line,
			"final stage has no CMD or ENTRYPOINT",
			"Set CMD or ENTRYPOINT in the final stage so the image states how it starts.")
	}
	return findings
}

func isDockerSocket(value string) bool {
	return strings.Contains(value, "/var/run/docker.sock") || strings.Contains(value, "/run/docker.sock")
}

func checkComposeEnv(out *[]model.Finding, rel, service string, envNode *compose.Node) {
	type pair struct {
		key, value string
		line       int
	}
	var pairs []pair
	switch envNode.Kind {
	case compose.KindList:
		for _, item := range envNode.List {
			if item == nil || item.Kind != compose.KindScalar {
				continue
			}
			if idx := strings.Index(item.Scalar, "="); idx > 0 {
				pairs = append(pairs, pair{key: item.Scalar[:idx], value: item.Scalar[idx+1:], line: item.Line})
			}
		}
	case compose.KindMap:
		for _, key := range envNode.Keys {
			child := envNode.Map[key]
			if child == nil || child.Kind != compose.KindScalar {
				continue
			}
			pairs = append(pairs, pair{key: key, value: child.Scalar, line: child.Line})
		}
	}
	for _, item := range pairs {
		if !regexSecretName.MatchString(item.key) {
			continue
		}
		lowerKey := strings.ToLower(item.key)
		if strings.HasSuffix(lowerKey, "_file") || strings.HasSuffix(lowerKey, "_path") {
			continue
		}
		value := strings.TrimSpace(item.value)
		if value == "" || strings.Contains(value, "$") {
			continue
		}
		evidence := fmt.Sprintf("service %s: environment %s=<redacted>", service, item.key)
		addFinding(out, "compose-secret-env", rel, item.line, evidence,
			"Literal secret in Compose environment; use a secret file, external secret store or ${VAR} reference.")
	}
}

func auditCompose(file *compose.File, rel string) []model.Finding {
	findings := []model.Finding{}
	for _, svc := range file.Services {
		node := svc.Node
		if child := node.Get("privileged"); child != nil {
			if enabled, ok := child.BoolValue(); ok && enabled {
				addFinding(&findings, "compose-privileged", rel, child.Line,
					"service "+svc.Name+": privileged=true",
					"Remove privileged mode; grant only the specific capabilities or devices the container needs.")
			}
		}
		if child := node.Get("network_mode"); child != nil {
			if strings.EqualFold(strings.TrimSpace(child.ScalarValue()), "host") {
				addFinding(&findings, "compose-host-network", rel, child.Line,
					"service "+svc.Name+": network_mode=host",
					"Use a bridge network with explicit ports instead of sharing the host network namespace.")
			}
		}
		if volumes := node.Get("volumes"); volumes != nil {
			found := false
			line := volumes.Line
			if volumes.Kind == compose.KindList {
				for _, item := range volumes.List {
					if item == nil {
						continue
					}
					volumeText := ""
					if item.Kind == compose.KindScalar {
						volumeText = item.Scalar
					} else if item.Kind == compose.KindMap {
						if source := item.Get("source"); source != nil {
							volumeText = source.ScalarValue()
						}
					}
					if isDockerSocket(volumeText) {
						found = true
						line = item.Line
						break
					}
				}
			} else if volumes.Kind == compose.KindScalar && isDockerSocket(volumes.Scalar) {
				found = true
			}
			if found {
				addFinding(&findings, "compose-docker-sock", rel, line,
					"service "+svc.Name+": mounts the Docker socket",
					"Mounting /var/run/docker.sock gives the container control of the Docker daemon and effectively root on the host.")
			}
		}
		userNode := node.Get("user")
		if userNode == nil || strings.TrimSpace(userNode.ScalarValue()) == "" {
			addFinding(&findings, "compose-root-user", rel, svc.Line,
				"service "+svc.Name+": user is not set",
				"Set a non-root user in Compose or confirm the image already switches to a non-root USER.")
		} else if isRootUser(userNode.ScalarValue()) {
			addFinding(&findings, "compose-root-user", rel, userNode.Line,
				"service "+svc.Name+": user="+strings.TrimSpace(userNode.ScalarValue()),
				"Set a non-root user in Compose or confirm the image already switches to a non-root USER.")
		}
		if imageNode := node.Get("image"); imageNode != nil {
			image := strings.TrimSpace(imageNode.ScalarValue())
			if image != "" {
				tag, _, hasTag, hasDigest := splitImageRef(image)
				if !hasDigest && (!hasTag || strings.EqualFold(tag, "latest")) {
					addFinding(&findings, "compose-latest-image", rel, imageNode.Line,
						"service "+svc.Name+": image="+image,
						"Pin the Compose image to a version tag or digest.")
				}
			}
		}
		if envNode := node.Get("environment"); envNode != nil {
			checkComposeEnv(&findings, rel, svc.Name, envNode)
		}
		if capNode := node.Get("cap_add"); capNode != nil {
			for _, value := range capNode.Values() {
				capability := strings.ToUpper(strings.TrimSpace(value))
				if riskyCaps[capability] {
					addFinding(&findings, "compose-capabilities", rel, capNode.Line,
						"service "+svc.Name+": cap_add="+capability,
						"Risky Linux capability added; grant only the minimum capabilities the container needs.")
					break
				}
			}
		}
	}
	return findings
}

func auditDockerignore(file *dockerignore.File, rel string) []model.Finding {
	findings := []model.Finding{}
	if !file.IgnoresGit() {
		addFinding(&findings, "dockerignore-git", rel, 1,
			"no pattern ignores .git",
			"Add .git to .dockerignore so repository metadata and history are not sent to the build context.")
	}
	if !file.IgnoresEnv() {
		addFinding(&findings, "dockerignore-env", rel, 1,
			"no pattern ignores .env files",
			"Add .env or .env* to .dockerignore so local secrets are not sent to the build context.")
	}
	return findings
}

func collectTargets(opts Options) ([]targetFile, error) {
	inputs := opts.Paths
	if len(inputs) == 0 {
		inputs = []string{"."}
	}
	var targets []targetFile
	seen := map[string]bool{}
	for _, raw := range inputs {
		info, err := os.Stat(raw)
		if err != nil {
			return nil, fmt.Errorf("path not found: %s", raw)
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			root := abs
			walkErr := filepath.WalkDir(root, func(current string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				relOS, relErr := filepath.Rel(root, current)
				if relErr != nil {
					return relErr
				}
				rel := filepath.ToSlash(relOS)
				if entry.IsDir() {
					if current == root {
						return nil
					}
					if skipDirs[entry.Name()] || config.IsIgnored(rel, opts.Ignore) {
						return filepath.SkipDir
					}
					return nil
				}
				if Classify(entry.Name()) == "" || config.IsIgnored(rel, opts.Ignore) {
					return nil
				}
				if !seen[current] {
					seen[current] = true
					targets = append(targets, targetFile{absPath: current, root: root, rel: rel})
				}
				return nil
			})
			if walkErr != nil {
				return nil, walkErr
			}
		} else {
			root := filepath.Dir(abs)
			rel := filepath.ToSlash(filepath.Base(abs))
			if config.IsIgnored(rel, opts.Ignore) {
				continue
			}
			if Classify(info.Name()) == "" {
				return nil, fmt.Errorf("unsupported file type: %s", raw)
			}
			if !seen[abs] {
				seen[abs] = true
				targets = append(targets, targetFile{absPath: abs, root: root, rel: rel})
			}
		}
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].root != targets[j].root {
			return targets[i].root < targets[j].root
		}
		return targets[i].rel < targets[j].rel
	})
	return targets, nil
}

// Scan collects and audits files under the requested paths.
func Scan(opts Options) (model.ScanResult, error) {
	result := model.ScanResult{
		Findings: []model.Finding{},
		Skipped:  []model.Skipped{},
	}
	targets, err := collectTargets(opts)
	if err != nil {
		return result, err
	}
	contexts := map[string]contextInfo{}
	ignoreScannedDirs := map[string]bool{}

	for _, target := range targets {
		data, err := os.ReadFile(target.absPath)
		if err != nil {
			result.Skipped = append(result.Skipped, model.Skipped{Path: target.rel, Reason: "unreadable"})
			continue
		}
		if len(data) > maxFileBytes {
			result.Skipped = append(result.Skipped, model.Skipped{Path: target.rel, Reason: "too large"})
			continue
		}
		head := data
		if len(head) > 8192 {
			head = head[:8192]
		}
		if bytes.IndexByte(head, 0) >= 0 {
			result.Skipped = append(result.Skipped, model.Skipped{Path: target.rel, Reason: "binary"})
			continue
		}
		content := string(data)
		switch Classify(filepath.Base(target.absPath)) {
		case "dockerfile":
			parsed, parseErr := dockerfile.Parse(content)
			if parseErr != nil {
				result.Skipped = append(result.Skipped, model.Skipped{Path: target.rel, Reason: "parse error: " + parseErr.Error()})
				continue
			}
			result.FilesScanned++
			result.Dockerfiles++
			for _, finding := range auditDockerfile(parsed, target.rel) {
				if !opts.Disabled[finding.Rule] {
					result.Findings = append(result.Findings, finding)
				}
			}
			absDir := filepath.Dir(target.absPath)
			key := target.root + "\x00" + absDir
			if _, exists := contexts[key]; !exists {
				contexts[key] = contextInfo{absDir: absDir, root: target.root, dockerfileRel: target.rel}
			}
		case "compose":
			parsed, parseErr := compose.Parse(content)
			if parseErr != nil {
				result.Skipped = append(result.Skipped, model.Skipped{Path: target.rel, Reason: "parse error: " + parseErr.Error()})
				continue
			}
			result.FilesScanned++
			result.ComposeFiles++
			for _, finding := range auditCompose(parsed, target.rel) {
				if !opts.Disabled[finding.Rule] {
					result.Findings = append(result.Findings, finding)
				}
			}
		case "dockerignore":
			parsed := dockerignore.Parse(content)
			result.FilesScanned++
			result.IgnoreFiles++
			ignoreScannedDirs[filepath.Dir(target.absPath)] = true
			for _, finding := range auditDockerignore(parsed, target.rel) {
				if !opts.Disabled[finding.Rule] {
					result.Findings = append(result.Findings, finding)
				}
			}
		}
	}

	contextKeys := make([]string, 0, len(contexts))
	for key := range contexts {
		contextKeys = append(contextKeys, key)
	}
	sort.Strings(contextKeys)
	for _, key := range contextKeys {
		ctx := contexts[key]
		if ignoreScannedDirs[ctx.absDir] {
			continue
		}
		ignorePath := filepath.Join(ctx.absDir, ".dockerignore")
		if info, statErr := os.Stat(ignorePath); statErr == nil && !info.IsDir() {
			data, readErr := os.ReadFile(ignorePath)
			if readErr != nil || len(data) > maxFileBytes {
				continue
			}
			relIgnoreOS, relErr := filepath.Rel(ctx.root, ignorePath)
			relIgnore := filepath.ToSlash(relIgnoreOS)
			if relErr != nil || strings.HasPrefix(relIgnore, "..") {
				relIgnore = ".dockerignore"
			}
			result.IgnoreFiles++
			ignoreScannedDirs[ctx.absDir] = true
			for _, finding := range auditDockerignore(dockerignore.Parse(string(data)), relIgnore) {
				if !opts.Disabled[finding.Rule] {
					result.Findings = append(result.Findings, finding)
				}
			}
			continue
		}
		relDir := path.Dir(ctx.dockerfileRel)
		relIgnore := ".dockerignore"
		if relDir != "." && relDir != "" {
			relIgnore = relDir + "/.dockerignore"
		}
		finding := makeFinding(
			"dockerignore-missing", relIgnore, 1,
			"Dockerfile "+ctx.dockerfileRel+" has no .dockerignore in its context directory",
			"A directory with a Dockerfile should include a .dockerignore to keep secrets, VCS data and caches out of the build context.",
			"missing:"+ctx.dockerfileRel,
		)
		if !opts.Disabled[finding.Rule] {
			result.Findings = append(result.Findings, finding)
		}
	}

	sort.SliceStable(result.Findings, func(i, j int) bool {
		a, b := result.Findings[i], result.Findings[j]
		if rules.Rank[a.Severity] != rules.Rank[b.Severity] {
			return rules.Rank[a.Severity] > rules.Rank[b.Severity]
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Evidence < b.Evidence
	})
	return result, nil
}
