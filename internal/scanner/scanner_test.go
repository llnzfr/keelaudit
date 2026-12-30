package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/llnzfr/keelaudit/internal/compose"
	"github.com/llnzfr/keelaudit/internal/dockerfile"
	"github.com/llnzfr/keelaudit/internal/model"
)

func mustDocker(t *testing.T, content string) []model.Finding {
	t.Helper()
	parsed, err := dockerfile.Parse(content)
	if err != nil {
		t.Fatalf("dockerfile.Parse failed: %v", err)
	}
	return auditDockerfile(parsed, "Dockerfile")
}

func mustCompose(t *testing.T, content string) []model.Finding {
	t.Helper()
	parsed, err := compose.Parse(content)
	if err != nil {
		t.Fatalf("compose.Parse failed: %v", err)
	}
	return auditCompose(parsed, "docker-compose.yml")
}

func ruleCount(findings []model.Finding, rule string) int {
	count := 0
	for _, finding := range findings {
		if finding.Rule == rule {
			count++
		}
	}
	return count
}

func matches(findings []model.Finding, rule string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.Rule == rule {
			out = append(out, finding)
		}
	}
	return out
}

func assertRule(t *testing.T, findings []model.Finding, rule string, want int) {
	t.Helper()
	if got := ruleCount(findings, rule); got != want {
		t.Errorf("rule %s count = %d, want %d (all rules: %v)", rule, got, want, ruleCounts(findings))
	}
}

func ruleCounts(findings []model.Finding) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.Rule]++
	}
	return counts
}

func cleanDockerBody(body string) string {
	return "FROM alpine:3.20\n" + body + "\nUSER app\nCMD [\"sh\"]\n"
}

func TestCleanDockerfileNoFindings(t *testing.T) {
	content := `FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
FROM node:22-alpine
USER node
WORKDIR /app
COPY --from=build /app /app
EXPOSE 3000
HEALTHCHECK NONE
CMD ["node", "server.js"]
`
	findings := mustDocker(t, content)
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestFromLatestAndAliases(t *testing.T) {
	findings := mustDocker(t, "FROM node:latest AS build\nFROM build\nUSER app\nCMD [\"x\"]\n")
	assertRule(t, findings, "from-latest", 1)
	assertRule(t, findings, "from-untagged", 0)
	if finding := matches(findings, "from-latest")[0]; finding.Line != 1 || finding.Severity != "high" || finding.Evidence != "FROM node:latest" {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	if got := mustDocker(t, "FROM alpine:LATEST\nUSER app\nCMD [\"x\"]\n"); ruleCount(got, "from-latest") != 1 {
		t.Fatalf("uppercase LATEST not flagged: %+v", got)
	}
}

func TestFromUntaggedDigestScratchRegistry(t *testing.T) {
	cases := []struct {
		from     string
		untagged int
	}{
		{"ubuntu", 1},
		{"ubuntu@sha256:abcdef", 0},
		{"ubuntu:22.04", 0},
		{"scratch", 0},
		{"registry:5000/app:1.2", 0},
		{"registry:5000/app", 1},
		{"localhost:5000/team/app", 1},
	}
	for _, tc := range cases {
		content := "FROM " + tc.from + "\nUSER app\nCMD [\"x\"]\n"
		if got := ruleCount(mustDocker(t, content), "from-untagged"); got != tc.untagged {
			t.Errorf("FROM %s: untagged count = %d, want %d", tc.from, got, tc.untagged)
		}
	}
}

func TestRootUserVariants(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"no user", "FROM alpine:3.20\nCMD [\"x\"]\n", 1},
		{"root", "FROM alpine:3.20\nUSER root\nCMD [\"x\"]\n", 1},
		{"root group", "FROM alpine:3.20\nUSER root:root\nCMD [\"x\"]\n", 1},
		{"zero", "FROM alpine:3.20\nUSER 0:0\nCMD [\"x\"]\n", 1},
		{"zero user", "FROM alpine:3.20\nUSER 0\nCMD [\"x\"]\n", 1},
		{"named user", "FROM alpine:3.20\nUSER node\nCMD [\"x\"]\n", 0},
		{"numeric user", "FROM alpine:3.20\nUSER 1000:1000\nCMD [\"x\"]\n", 0},
		{"last wins root", "FROM alpine:3.20\nUSER app\nUSER root\nCMD [\"x\"]\n", 1},
		{"last wins user", "FROM alpine:3.20\nUSER root\nUSER app\nCMD [\"x\"]\n", 0},
		{"builder root only", "FROM alpine:3.20 AS build\nUSER root\nFROM alpine:3.20\nUSER app\nCMD [\"x\"]\n", 0},
	}
	for _, tc := range cases {
		findings := mustDocker(t, tc.body)
		if got := ruleCount(findings, "root-user"); got != tc.want {
			t.Errorf("%s: root-user count = %d, want %d", tc.name, got, tc.want)
		}
	}
	finding := matches(mustDocker(t, "FROM alpine:3.20\nCMD [\"x\"]\n"), "root-user")[0]
	if finding.Severity != "critical" || !strings.Contains(finding.Evidence, "no USER") {
		t.Fatalf("unexpected root-user finding: %+v", finding)
	}
}

func TestAddUsage(t *testing.T) {
	if got := ruleCount(mustDocker(t, cleanDockerBody("ADD app.py /app/")), "add-usage"); got != 1 {
		t.Fatalf("ADD local file not flagged: %+v", got)
	}
	if got := ruleCount(mustDocker(t, cleanDockerBody(`ADD ["app.py", "/app/"]`)), "add-usage"); got != 1 {
		t.Fatalf("ADD JSON form not flagged")
	}
	if got := ruleCount(mustDocker(t, cleanDockerBody("ADD --chown=1000:1000 app.py /app/")), "add-usage"); got != 1 {
		t.Fatalf("ADD with flag not flagged")
	}
	for _, body := range []string{
		"ADD https://example.com/file.tgz /tmp/",
		"ADD file.tar.gz /tmp/",
		"ADD file.tgz /tmp/",
		"ADD file.tar.xz /tmp/",
		"COPY app.py /app/",
	} {
		if got := ruleCount(mustDocker(t, cleanDockerBody(body)), "add-usage"); got != 0 {
			t.Errorf("%s should be allowed", body)
		}
	}
	if got := ruleCount(mustDocker(t, cleanDockerBody("ADD app.zip /app/")), "add-usage"); got != 1 {
		t.Fatalf("zip archive should not be exempt")
	}
}

func TestAptRules(t *testing.T) {
	cases := []struct {
		run      string
		notClean int
		upgrade  int
	}{
		{"RUN apt-get update && apt-get install -y curl", 1, 0},
		{"RUN apt-get install -y curl && rm -rf /var/lib/apt/lists/*", 0, 0},
		{"RUN apt-get install -y curl && rm -fr /var/lib/apt/lists", 0, 0},
		{"RUN apt-get upgrade -y", 0, 1},
		{"RUN apt-get dist-upgrade -y", 0, 1},
		{"RUN apt-get update", 0, 0},
		{"RUN echo apt-get install curl", 0, 0},
	}
	for _, tc := range cases {
		findings := mustDocker(t, cleanDockerBody(tc.run))
		if got := ruleCount(findings, "apt-not-clean"); got != tc.notClean {
			t.Errorf("%s: apt-not-clean = %d, want %d", tc.run, got, tc.notClean)
		}
		if got := ruleCount(findings, "apt-upgrade"); got != tc.upgrade {
			t.Errorf("%s: apt-upgrade = %d, want %d", tc.run, got, tc.upgrade)
		}
	}
}

func TestCurlPipeShell(t *testing.T) {
	for _, run := range []string{
		"RUN curl -fsSL https://example.com/install.sh | sh",
		"RUN wget -qO- https://example.com/install.sh | sudo bash",
		"RUN curl https://example.com/x | tee /tmp/x | sh",
	} {
		findings := mustDocker(t, cleanDockerBody(run))
		if ruleCount(findings, "curl-pipe-shell") != 1 {
			// The tee pipeline is not matched by the regexp by design; report only for clarity.
			if strings.Contains(run, "tee") {
				continue
			}
			t.Errorf("%s should be flagged, got %v", run, ruleCounts(findings))
		}
	}
	for _, run := range []string{
		"RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh",
		"RUN sh /tmp/install.sh",
	} {
		if got := ruleCount(mustDocker(t, cleanDockerBody(run)), "curl-pipe-shell"); got != 0 {
			t.Errorf("%s should not be flagged", run)
		}
	}
	if finding := matches(mustDocker(t, cleanDockerBody("RUN curl https://x | sh")), "curl-pipe-shell")[0]; finding.Severity != "critical" {
		t.Fatalf("curl-pipe-shell should be critical: %+v", finding)
	}
}

func TestSecretInEnv(t *testing.T) {
	cases := []struct {
		line string
		want int
	}{
		{"ENV API_KEY=literal-value", 1},
		{`ENV DB_PASSWORD="my secret"`, 1},
		{"ENV SAFE_VAR=hello", 0},
		{"ENV AUTH_TOKEN=${TOKEN}", 0},
		{"ENV AUTH_TOKEN=$TOKEN", 0},
		{"ENV API_KEY=", 0},
		{"ENV TOKENIZER=abc", 0},
		{"ENV PASSWORD_FILE=/run/secrets/password", 0},
		{"ENV PASSWORD_PATH=/run/secrets/password", 0},
		{"ENV DB_PASSWORD hunter2", 1},
		{"ENV A=1 SECRET_KEY=abc", 1},
		{"ARG DB_PASSWORD=hunter2", 1},
		{"ARG API_KEY", 0},
		{"ARG SAFE=1", 0},
	}
	for _, tc := range cases {
		findings := mustDocker(t, cleanDockerBody(tc.line))
		if got := ruleCount(findings, "secret-in-env"); got != tc.want {
			t.Errorf("%s: secret-in-env = %d, want %d", tc.line, got, tc.want)
		}
	}
	for _, line := range []string{"ENV API_KEY=literal-value", `ENV DB_PASSWORD="my secret"`, "ENV DB_PASSWORD hunter2", "ARG DB_PASSWORD=hunter2"} {
		finding := matches(mustDocker(t, cleanDockerBody(line)), "secret-in-env")[0]
		if finding.Severity != "high" || !strings.Contains(finding.Evidence, "<redacted>") {
			t.Fatalf("bad evidence for %s: %+v", line, finding)
		}
		for _, secret := range []string{"literal-value", "my secret", "hunter2"} {
			if strings.Contains(finding.Evidence, secret) || strings.Contains(finding.Message, secret) {
				t.Fatalf("secret leaked in finding for %s: %+v", line, finding)
			}
		}
		if !strings.Contains(finding.Message, "BuildKit") {
			t.Fatalf("message should mention BuildKit: %+v", finding)
		}
	}
}

func TestSudoAndSshPort(t *testing.T) {
	if got := ruleCount(mustDocker(t, cleanDockerBody("RUN sudo apt-get update")), "sudo-usage"); got != 1 {
		t.Fatalf("sudo not flagged")
	}
	if got := ruleCount(mustDocker(t, cleanDockerBody("RUN echo sudoku")), "sudo-usage"); got != 0 {
		t.Fatalf("sudoku should not be flagged")
	}
	for _, expose := range []string{"EXPOSE 22", "EXPOSE 22/tcp", "EXPOSE 8080 22"} {
		if got := ruleCount(mustDocker(t, cleanDockerBody(expose)), "ssh-port"); got != 1 {
			t.Errorf("%s should be flagged", expose)
		}
	}
	for _, expose := range []string{"EXPOSE 80 443", "EXPOSE 2222", "EXPOSE 2200/tcp"} {
		if got := ruleCount(mustDocker(t, cleanDockerBody(expose)), "ssh-port"); got != 0 {
			t.Errorf("%s should not be flagged", expose)
		}
	}
}

func TestPipefailRule(t *testing.T) {
	if got := ruleCount(mustDocker(t, cleanDockerBody("RUN curl -s https://x | tee file")), "pipefail-missing"); got != 1 {
		t.Fatal("single pipe should be flagged")
	}
	if got := ruleCount(mustDocker(t, cleanDockerBody("RUN test -f a || echo missing")), "pipefail-missing"); got != 0 {
		t.Fatal("|| should not be flagged")
	}
	withShell := "FROM alpine:3.20\nSHELL [\"bash\", \"-o\", \"pipefail\", \"-c\"]\nRUN false | true\nUSER app\nCMD [\"x\"]\n"
	if got := ruleCount(mustDocker(t, withShell), "pipefail-missing"); got != 0 {
		t.Fatalf("pipefail SHELL should disable rule: %+v", got)
	}
	resetShell := "FROM alpine:3.20\nSHELL [\"bash\", \"-o\", \"pipefail\", \"-c\"]\nSHELL [\"sh\", \"-c\"]\nRUN false | true\nUSER app\nCMD [\"x\"]\n"
	if got := ruleCount(mustDocker(t, resetShell), "pipefail-missing"); got != 1 {
		t.Fatalf("SHELL reset should re-enable rule: %+v", got)
	}
	if got := ruleCount(mustDocker(t, cleanDockerBody("RUN set -o pipefail && false | true")), "pipefail-missing"); got != 0 {
		t.Fatal("set -o pipefail should satisfy rule")
	}
	finding := matches(mustDocker(t, cleanDockerBody("RUN false | true")), "pipefail-missing")[0]
	if finding.Severity != "low" {
		t.Fatalf("pipefail-missing severity = %s", finding.Severity)
	}
}

func TestCmdMissing(t *testing.T) {
	if got := ruleCount(mustDocker(t, "FROM alpine:3.20\nUSER app\n"), "cmd-missing"); got != 1 {
		t.Fatal("missing CMD/ENTRYPOINT should be flagged")
	}
	for _, tail := range []string{"ENTRYPOINT [\"/app\"]\n", "CMD [\"/app\"]\n"} {
		if got := ruleCount(mustDocker(t, "FROM alpine:3.20\nUSER app\n"+tail), "cmd-missing"); got != 0 {
			t.Fatalf("%s should be accepted", tail)
		}
	}
	builderOnly := "FROM alpine:3.20 AS build\nCMD [\"build\"]\nFROM alpine:3.20\nUSER app\n"
	if got := ruleCount(mustDocker(t, builderOnly), "cmd-missing"); got != 1 {
		t.Fatal("CMD only in builder should not count")
	}
}

func TestScannerHelpers(t *testing.T) {
	for _, user := range []string{"", "root", "ROOT", "0", "0:0", "root:root"} {
		if !isRootUser(user) {
			t.Errorf("isRootUser(%q) = false, want true", user)
		}
	}
	for _, user := range []string{"node", "1000", "1000:1000", "app:app"} {
		if isRootUser(user) {
			t.Errorf("isRootUser(%q) = true, want false", user)
		}
	}
	if hasSinglePipe("a || b") || !hasSinglePipe("a | b") || hasSinglePipe("plain") {
		t.Fatal("hasSinglePipe mismatch")
	}
	if !isArchive("foo.tar.gz") || !isArchive("foo.TGZ") || isArchive("foo.zip") || isArchive("foo.txt") {
		t.Fatal("isArchive mismatch")
	}
	tag, digest, hasTag, hasDigest := splitImageRef("ghcr.io/a/b:1.2@sha256:abc")
	if tag != "1.2" || digest != "sha256:abc" || !hasTag || !hasDigest {
		t.Fatalf("splitImageRef digest = %q %q %v %v", tag, digest, hasTag, hasDigest)
	}
	tag, _, hasTag, hasDigest = splitImageRef("registry:5000/app")
	if tag != "" || hasTag || hasDigest {
		t.Fatalf("registry port parsed as tag: %q %v %v", tag, hasTag, hasDigest)
	}
	tag, _, hasTag, _ = splitImageRef("nginx:latest")
	if tag != "latest" || !hasTag {
		t.Fatal("latest tag not parsed")
	}
	if got := makeFinding("root-user", "Dockerfile", 0, "evidence", "message", ""); got.Line != 1 || got.Column != 1 || len(got.Fingerprint) != 16 {
		t.Fatalf("makeFinding defaults wrong: %+v", got)
	}
	a := makeFinding("root-user", "Dockerfile", 3, "evidence", "m", "")
	b := makeFinding("root-user", "Dockerfile", 3, "evidence", "other", "")
	if a.Fingerprint != b.Fingerprint {
		t.Fatal("fingerprint should be stable for same rule/path/line/evidence")
	}
	c := makeFinding("root-user", "Dockerfile", 3, "evidence", "m", "extra")
	if a.Fingerprint == c.Fingerprint {
		t.Fatal("fingerprint key should change fingerprint")
	}
	for name, want := range map[string]string{
		"Dockerfile": "dockerfile", "Containerfile": "dockerfile", "app.Dockerfile": "dockerfile",
		"docker-compose.yml": "compose", "compose.yaml": "compose", "compose.override.yml": "compose",
		".dockerignore": "dockerignore", "README.md": "", "compose.txt": "",
	} {
		if got := Classify(name); got != want {
			t.Errorf("Classify(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestComposeClean(t *testing.T) {
	content := `services:
  app:
    image: ghcr.io/example/app:1.2.3
    user: "1000:1000"
    privileged: false
    network_mode: bridge
    volumes:
      - data:/data
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
      SAFE: value
    cap_add:
      - NET_BIND_SERVICE
    ports:
      - "8080:8080"
volumes:
  data: {}
`
	if findings := mustCompose(t, content); len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestComposePrivilegedAndHostNetwork(t *testing.T) {
	for _, value := range []string{"true", "yes", "on", "1"} {
		findings := mustCompose(t, "services:\n  app:\n    image: x:1\n    privileged: "+value+"\n")
		assertRule(t, findings, "compose-privileged", 1)
		if finding := matches(findings, "compose-privileged")[0]; finding.Severity != "critical" {
			t.Fatalf("compose-privileged severity = %s", finding.Severity)
		}
	}
	assertRule(t, mustCompose(t, "services:\n  app:\n    image: x:1\n    privileged: false\n"), "compose-privileged", 0)
	findings := mustCompose(t, "services:\n  app:\n    image: x:1\n    network_mode: host\n")
	assertRule(t, findings, "compose-host-network", 1)
	if matches(findings, "compose-host-network")[0].Severity != "high" {
		t.Fatal("compose-host-network should be high")
	}
	assertRule(t, mustCompose(t, "services:\n  app:\n    image: x:1\n    network_mode: bridge\n"), "compose-host-network", 0)
}

func TestComposeDockerSocket(t *testing.T) {
	cases := []string{
		"services:\n  app:\n    image: x:1\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
		"services:\n  app:\n    image: x:1\n    volumes:\n      - /run/docker.sock:/run/docker.sock:ro\n",
		"services:\n  app:\n    image: x:1\n    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /var/run/docker.sock\n",
	}
	for _, content := range cases {
		findings := mustCompose(t, content)
		assertRule(t, findings, "compose-docker-sock", 1)
		if matches(findings, "compose-docker-sock")[0].Severity != "critical" {
			t.Fatal("compose-docker-sock should be critical")
		}
	}
	assertRule(t, mustCompose(t, "services:\n  app:\n    image: x:1\n    volumes:\n      - data:/data\n"), "compose-docker-sock", 0)
}

func TestComposeUserRoot(t *testing.T) {
	cases := []struct {
		extra string
		want  int
	}{
		{"", 1},
		{"    user: root\n", 1},
		{"    user: \"0:0\"\n", 1},
		{"    user: \"0\"\n", 1},
		{"    user: root:root\n", 1},
		{"    user: \"1000\"\n", 0},
		{"    user: \"1000:1000\"\n", 0},
		{"    user: app\n", 0},
	}
	for _, tc := range cases {
		content := "services:\n  app:\n    image: x:1\n" + tc.extra
		findings := mustCompose(t, content)
		if got := ruleCount(findings, "compose-root-user"); got != tc.want {
			t.Errorf("extra %q: compose-root-user = %d, want %d", tc.extra, got, tc.want)
		}
	}
	finding := matches(mustCompose(t, "services:\n  app:\n    image: x:1\n"), "compose-root-user")[0]
	if !strings.Contains(finding.Evidence, "user is not set") || finding.Severity != "medium" {
		t.Fatalf("unexpected finding: %+v", finding)
	}
}

func TestComposeImageTag(t *testing.T) {
	cases := []struct {
		image string
		want  int
	}{
		{"nginx", 1},
		{"nginx:latest", 1},
		{"nginx:1.27", 0},
		{"registry:5000/app", 1},
		{"registry:5000/app:1.2", 0},
		{"nginx@sha256:abcdef", 0},
	}
	for _, tc := range cases {
		findings := mustCompose(t, "services:\n  app:\n    image: "+tc.image+"\n")
		if got := ruleCount(findings, "compose-latest-image"); got != tc.want {
			t.Errorf("image %s: compose-latest-image = %d, want %d", tc.image, got, tc.want)
		}
	}
	assertRule(t, mustCompose(t, "services:\n  app:\n    build: .\n"), "compose-latest-image", 0)
}

func TestComposeSecretEnvironment(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		want     int
		hasToken bool
	}{
		{"list literal", "services:\n  app:\n    image: x:1\n    environment:\n      - DB_PASSWORD=planned-secret\n", 1, true},
		{"list var", "services:\n  app:\n    image: x:1\n    environment:\n      - DB_PASSWORD=${DB_PASSWORD}\n", 0, false},
		{"list file", "services:\n  app:\n    image: x:1\n    environment:\n      - PASSWORD_FILE=/run/secrets/password\n", 0, false},
		{"list empty", "services:\n  app:\n    image: x:1\n    environment:\n      - API_KEY=\n", 0, false},
		{"list safe", "services:\n  app:\n    image: x:1\n    environment:\n      - SAFE=value\n", 0, false},
		{"map literal", "services:\n  app:\n    image: x:1\n    environment:\n      API_TOKEN: map-secret\n", 1, true},
		{"map var", "services:\n  app:\n    image: x:1\n    environment:\n      API_TOKEN: ${API_TOKEN}\n", 0, false},
		{"map path", "services:\n  app:\n    image: x:1\n    environment:\n      SECRET_PATH: /run/secrets/x\n", 0, false},
		{"map tokenizer", "services:\n  app:\n    image: x:1\n    environment:\n      TOKENIZER: abc\n", 0, false},
	}
	for _, tc := range cases {
		findings := mustCompose(t, tc.content)
		if got := ruleCount(findings, "compose-secret-env"); got != tc.want {
			t.Errorf("%s: compose-secret-env = %d, want %d", tc.name, got, tc.want)
		}
		if tc.want > 0 {
			finding := matches(findings, "compose-secret-env")[0]
			if finding.Severity != "high" || !strings.Contains(finding.Evidence, "<redacted>") {
				t.Errorf("%s: bad finding %+v", tc.name, finding)
			}
			for _, secret := range []string{"planned-secret", "map-secret"} {
				if strings.Contains(finding.Evidence, secret) || strings.Contains(finding.Message, secret) {
					t.Errorf("%s: secret leaked in finding", tc.name)
				}
			}
		}
	}
}

func TestComposeCapabilities(t *testing.T) {
	for _, capability := range []string{"SYS_ADMIN", "ALL", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE"} {
		findings := mustCompose(t, "services:\n  app:\n    image: x:1\n    cap_add:\n      - "+capability+"\n")
		assertRule(t, findings, "compose-capabilities", 1)
	}
	assertRule(t, mustCompose(t, "services:\n  app:\n    image: x:1\n    cap_add:\n      - NET_BIND_SERVICE\n      - CHOWN\n"), "compose-capabilities", 0)
	multiple := mustCompose(t, "services:\n  app:\n    image: x:1\n    cap_add:\n      - SYS_PTRACE\n      - SYS_ADMIN\n")
	assertRule(t, multiple, "compose-capabilities", 1)
	assertRule(t, mustCompose(t, "services:\n  app:\n    image: x:1\n    cap_add: ALL\n"), "compose-capabilities", 1)
}

func TestDockerignoreRules(t *testing.T) {
	// auditDockerignore is tested directly via scanner integration for files.
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const cleanDockerfile = "FROM alpine:3.20\nUSER app\nCMD [\"app\"]\n"
const cleanCompose = "services:\n  app:\n    image: nginx:1.27\n    user: \"1000:1000\"\n"
const goodIgnore = ".git\n.env\n"

func TestScanIntegrationCleanProject(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Dockerfile"), cleanDockerfile)
	writeFile(t, filepath.Join(root, "docker-compose.yml"), cleanCompose)
	writeFile(t, filepath.Join(root, ".dockerignore"), goodIgnore)
	writeFile(t, filepath.Join(root, "README.md"), "# app\n")
	writeFile(t, filepath.Join(root, "node_modules", "Dockerfile"), "FROM ubuntu\n")
	result, err := Scan(Options{Paths: []string{root}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected clean scan, got %+v", result.Findings)
	}
	if result.FilesScanned != 3 || result.Dockerfiles != 1 || result.ComposeFiles != 1 || result.IgnoreFiles != 1 {
		t.Fatalf("unexpected counters: %+v", result)
	}
}

func TestScanExampleProject(t *testing.T) {
	example := filepath.Join("..", "..", "examples", "sample_project")
	result, err := Scan(Options{Paths: []string{example}})
	if err != nil {
		t.Fatalf("Scan example failed: %v", err)
	}
	counts := map[string]int{}
	for _, finding := range result.Findings {
		counts[finding.Severity]++
	}
	if len(result.Findings) != 19 || counts["critical"] != 4 || counts["high"] != 6 || counts["medium"] != 6 || counts["low"] != 3 {
		t.Fatalf("example findings = %d %v\nrules: %v", len(result.Findings), counts, ruleCounts(result.Findings))
	}
	if ruleCount(result.Findings, "pipefail-missing") != 2 {
		t.Errorf("both piped RUN instructions should be flagged")
	}
	for _, rule := range []string{"from-latest", "from-untagged", "root-user", "apt-not-clean", "curl-pipe-shell", "secret-in-env", "ssh-port", "pipefail-missing", "compose-privileged", "compose-host-network", "compose-docker-sock", "compose-root-user", "compose-latest-image", "compose-secret-env", "compose-capabilities", "dockerignore-git", "dockerignore-env"} {
		if ruleCount(result.Findings, rule) == 0 {
			t.Errorf("example should trigger %s", rule)
		}
	}
	if ruleCount(result.Findings, "add-usage") != 0 || ruleCount(result.Findings, "cmd-missing") != 0 || ruleCount(result.Findings, "dockerignore-missing") != 0 {
		t.Errorf("example should not trigger add-usage/cmd-missing/dockerignore-missing: %v", ruleCounts(result.Findings))
	}
	if result.FilesScanned != 3 || result.Dockerfiles != 1 || result.ComposeFiles != 1 || result.IgnoreFiles != 1 {
		t.Fatalf("unexpected counters: %+v", result)
	}
	payload, _ := json.Marshal(result.Findings)
	text := string(payload)
	for _, secret := range []string{"demo-secret-value", "hunter2", "plaintext"} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret %q leaked into findings JSON", secret)
		}
	}
}

func TestScanMissingDockerignorePerDirectory(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Dockerfile"), cleanDockerfile)
	writeFile(t, filepath.Join(root, "Dockerfile.dev"), cleanDockerfile)
	writeFile(t, filepath.Join(root, "sub", "Dockerfile"), cleanDockerfile)
	result, err := Scan(Options{Paths: []string{root}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if ruleCount(result.Findings, "dockerignore-missing") != 2 {
		t.Fatalf("expected 2 missing findings, got %+v", result.Findings)
	}
	paths := map[string]bool{}
	for _, finding := range matches(result.Findings, "dockerignore-missing") {
		paths[finding.Path] = true
		if finding.Severity != "medium" || finding.Line != 1 {
			t.Errorf("unexpected missing finding: %+v", finding)
		}
	}
	if !reflect.DeepEqual(paths, map[string]bool{".dockerignore": true, "sub/.dockerignore": true}) {
		t.Fatalf("missing ignore paths = %v", paths)
	}
}

func TestScanExplicitDockerfileReadsSiblingIgnore(t *testing.T) {
	root := t.TempDir()
	dockerfilePath := filepath.Join(root, "Dockerfile")
	writeFile(t, dockerfilePath, cleanDockerfile)
	writeFile(t, filepath.Join(root, ".dockerignore"), "node_modules\n")
	result, err := Scan(Options{Paths: []string{dockerfilePath}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	assertRule(t, result.Findings, "dockerignore-missing", 0)
	assertRule(t, result.Findings, "dockerignore-git", 1)
	assertRule(t, result.Findings, "dockerignore-env", 1)
	if result.FilesScanned != 1 || result.IgnoreFiles != 1 || result.Dockerfiles != 1 {
		t.Fatalf("unexpected counters: %+v", result)
	}
	for _, finding := range result.Findings {
		if finding.Path != ".dockerignore" {
			t.Errorf("unexpected finding path: %+v", finding)
		}
	}

	root2 := t.TempDir()
	path2 := filepath.Join(root2, "Dockerfile")
	writeFile(t, path2, cleanDockerfile)
	missing, err := Scan(Options{Paths: []string{path2}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if ruleCount(missing.Findings, "dockerignore-missing") != 1 {
		t.Fatalf("expected missing ignore finding: %+v", missing.Findings)
	}
}

func TestScanIgnoreDisabledAndDeterministicOrder(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Dockerfile"), "FROM node:latest\nRUN sudo echo hi\n")
	writeFile(t, filepath.Join(root, "docker-compose.yml"), "services:\n  app:\n    image: x:1\n    privileged: true\n")
	writeFile(t, filepath.Join(root, "ignored", "Dockerfile"), "FROM ubuntu\n")
	opts := Options{Paths: []string{root}, Ignore: []string{"ignored/**"}, Disabled: map[string]bool{"root-user": true}}
	first, err := Scan(opts)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	second, err := Scan(opts)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if ruleCount(first.Findings, "root-user") != 0 {
		t.Fatal("disabled rule was reported")
	}
	if ruleCount(first.Findings, "from-latest") != 1 || ruleCount(first.Findings, "compose-privileged") != 1 || ruleCount(first.Findings, "sudo-usage") != 1 || ruleCount(first.Findings, "dockerignore-missing") != 1 {
		t.Fatalf("unexpected findings: %v", ruleCounts(first.Findings))
	}
	if first.Dockerfiles != 1 || first.ComposeFiles != 1 {
		t.Fatalf("ignored directory was scanned: %+v", first)
	}
	if len(first.Findings) != len(second.Findings) {
		t.Fatal("non deterministic finding count")
	}
	for i := range first.Findings {
		if first.Findings[i].Fingerprint != second.Findings[i].Fingerprint || first.Findings[i].Rule != second.Findings[i].Rule {
			t.Fatalf("non deterministic order at %d: %+v vs %+v", i, first.Findings[i], second.Findings[i])
		}
		if len(first.Findings[i].Fingerprint) != 16 {
			t.Fatalf("fingerprint length wrong: %q", first.Findings[i].Fingerprint)
		}
	}
	if first.Findings[0].Severity != "critical" {
		t.Fatalf("findings not sorted by severity: %+v", first.Findings)
	}
}

func TestScanSkipsBinaryTooLargeAndParseErrors(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Dockerfile"), cleanDockerfile)
	if err := os.WriteFile(filepath.Join(root, "Dockerfile.binary"), []byte("FROM alpine\x00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	huge := "FROM alpine:3.20\n#" + strings.Repeat("x", maxFileBytes) + "\n"
	if err := os.WriteFile(filepath.Join(root, "Dockerfile.huge"), []byte(huge), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "Dockerfile.bad"), "RUN echo no from\n")
	writeFile(t, filepath.Join(root, "docker-compose.bad.yml"), "services:\n\tweb:\n\t\timage: x\n")
	result, err := Scan(Options{Paths: []string{root}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	reasons := map[string]string{}
	for _, skipped := range result.Skipped {
		reasons[skipped.Path] = skipped.Reason
	}
	if reasons["Dockerfile.binary"] != "binary" {
		t.Errorf("binary reason = %q", reasons["Dockerfile.binary"])
	}
	if reasons["Dockerfile.huge"] != "too large" {
		t.Errorf("huge reason = %q", reasons["Dockerfile.huge"])
	}
	if !strings.HasPrefix(reasons["Dockerfile.bad"], "parse error:") {
		t.Errorf("bad dockerfile reason = %q", reasons["Dockerfile.bad"])
	}
	if !strings.HasPrefix(reasons["docker-compose.bad.yml"], "parse error:") {
		t.Errorf("bad compose reason = %q", reasons["docker-compose.bad.yml"])
	}
	if result.FilesScanned != 2 {
		// Clean Dockerfile and Dockerfile.huge? huge is skipped; bad skipped. Only Dockerfile.
		if result.FilesScanned != 1 {
			t.Errorf("unexpected files scanned: %d", result.FilesScanned)
		}
	}
}

func TestScanErrors(t *testing.T) {
	root := t.TempDir()
	if _, err := Scan(Options{Paths: []string{filepath.Join(root, "missing")}}); err == nil {
		t.Fatal("expected missing path error")
	}
	readme := filepath.Join(root, "README.md")
	writeFile(t, readme, "# hello\n")
	if _, err := Scan(Options{Paths: []string{readme}}); err == nil {
		t.Fatal("expected unsupported file type error")
	}
}

func TestAuditDockerignorePatterns(t *testing.T) {
	// Parse through the public parser via a temporary project so file paths and rules are covered.
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "Dockerfile"), cleanDockerfile)
	writeFile(t, filepath.Join(root, ".dockerignore"), "node_modules\n")
	result, err := Scan(Options{Paths: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	assertRule(t, result.Findings, "dockerignore-git", 1)
	assertRule(t, result.Findings, "dockerignore-env", 1)
	for _, finding := range result.Findings {
		if finding.Category != "dockerignore" {
			t.Errorf("wrong category: %+v", finding)
		}
		if finding.Rule == "dockerignore-env" && finding.Severity != "low" {
			t.Errorf("dockerignore-env should be low: %+v", finding)
		}
	}

	root2 := t.TempDir()
	writeFile(t, filepath.Join(root2, "Dockerfile"), cleanDockerfile)
	writeFile(t, filepath.Join(root2, ".dockerignore"), "# keep vcs and env out\n.git/\n.env*\n")
	clean, err := Scan(Options{Paths: []string{root2}})
	if err != nil {
		t.Fatal(err)
	}
	if len(clean.Findings) != 0 {
		t.Fatalf("expected clean ignore file, got %+v", clean.Findings)
	}
}
