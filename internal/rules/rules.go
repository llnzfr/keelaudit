// Package rules holds the rule catalog for keelaudit.
package rules

// Rule describes one static audit rule.
type Rule struct {
	ID          string
	Title       string
	Severity    string
	Category    string
	Description string
}

// Severities ordered from most to least severe.
var Severities = []string{"critical", "high", "medium", "low"}

// FailOnValues lists accepted fail_on / --fail-on values.
var FailOnValues = []string{"critical", "high", "medium", "low", "none"}

// Rank maps a severity to its numeric rank (higher is more severe).
var Rank = map[string]int{
	"critical": 3,
	"high":     2,
	"medium":   1,
	"low":      0,
}

// Rules is the full 22-rule catalog.
var Rules = []Rule{
	{
		ID: "from-latest", Title: "Base image uses the latest tag", Severity: "high", Category: "dockerfile",
		Description: "Pin a specific version or digest instead of :latest so builds are repeatable and reviewed changes are intentional.",
	},
	{
		ID: "from-untagged", Title: "Base image has no tag or digest", Severity: "medium", Category: "dockerfile",
		Description: "A base image without a tag or digest silently follows the registry default tag. Pin a version or digest. Stage aliases and scratch are exempt.",
	},
	{
		ID: "root-user", Title: "Final stage runs as root", Severity: "critical", Category: "dockerfile",
		Description: "The final stage has no USER instruction, or its last USER resolves to root/0. Create and switch to a non-root user.",
	},
	{
		ID: "add-usage", Title: "ADD used for local files", Severity: "medium", Category: "dockerfile",
		Description: "Use COPY for local files. ADD is only needed for remote URLs and automatic archive extraction (hadolint DL3020).",
	},
	{
		ID: "apt-not-clean", Title: "apt-get install leaves package lists", Severity: "medium", Category: "dockerfile",
		Description: "Remove /var/lib/apt/lists in the same RUN instruction after apt-get install to keep the image small (hadolint DL3009).",
	},
	{
		ID: "apt-upgrade", Title: "apt-get upgrade in image build", Severity: "medium", Category: "dockerfile",
		Description: "Upgrading packages inside a build makes the image non-reproducible. Rebuild from an updated base image instead.",
	},
	{
		ID: "curl-pipe-shell", Title: "Remote script piped to a shell", Severity: "critical", Category: "dockerfile",
		Description: "curl or wget piped directly into sh/bash executes unreviewed remote code at build time. Download, verify a checksum and then run.",
	},
	{
		ID: "secret-in-env", Title: "Literal secret in ENV or ARG", Severity: "high", Category: "dockerfile",
		Description: "ENV and ARG values are stored in image metadata and build history. Use BuildKit secrets (RUN --mount=type=secret) or a runtime secret store.",
	},
	{
		ID: "sudo-usage", Title: "sudo in RUN instruction", Severity: "medium", Category: "dockerfile",
		Description: "Avoid sudo inside containers; the build already controls users with USER and apt/package tools should run as root before switching users.",
	},
	{
		ID: "ssh-port", Title: "SSH port exposed", Severity: "medium", Category: "dockerfile",
		Description: "EXPOSE 22 suggests an SSH server may run in the container. Prefer docker exec or kubectl exec for debugging.",
	},
	{
		ID: "pipefail-missing", Title: "RUN pipeline without pipefail", Severity: "low", Category: "dockerfile",
		Description: "A RUN instruction with a shell pipeline can succeed when the left side fails unless pipefail is set (hadolint DL4006). Heuristic: skipped after a SHELL with pipefail or a RUN containing pipefail.",
	},
	{
		ID: "cmd-missing", Title: "Final stage has no CMD or ENTRYPOINT", Severity: "medium", Category: "dockerfile",
		Description: "Set CMD or ENTRYPOINT in the final stage so the image states how it starts.",
	},
	{
		ID: "compose-privileged", Title: "Compose service is privileged", Severity: "critical", Category: "compose",
		Description: "privileged: true gives the container almost all host capabilities and device access. Remove it or grant only the capabilities you need.",
	},
	{
		ID: "compose-host-network", Title: "Compose service uses host network", Severity: "high", Category: "compose",
		Description: "network_mode: host removes network isolation and exposes host interfaces and ports. Use a bridge network with published ports.",
	},
	{
		ID: "compose-docker-sock", Title: "Docker socket mounted into container", Severity: "critical", Category: "compose",
		Description: "Mounting /var/run/docker.sock gives the container control of the Docker daemon, which is effectively root on the host.",
	},
	{
		ID: "compose-root-user", Title: "Compose service does not set a non-root user", Severity: "medium", Category: "compose",
		Description: "The service has no user or sets root/0. Confirm the image's USER or set a non-root user in Compose. Heuristic: absence alone is reported.",
	},
	{
		ID: "compose-latest-image", Title: "Compose image is untagged or uses latest", Severity: "medium", Category: "compose",
		Description: "Pin the image to a version tag or digest so deployments are repeatable.",
	},
	{
		ID: "compose-secret-env", Title: "Literal secret in Compose environment", Severity: "high", Category: "compose",
		Description: "Environment values are visible in container inspect output and config. Use a secret file, an external secret manager, or variable references.",
	},
	{
		ID: "compose-capabilities", Title: "Risky Linux capability added", Severity: "high", Category: "compose",
		Description: "cap_add entries such as ALL, SYS_ADMIN, NET_ADMIN or SYS_PTRACE weaken container isolation. Add only the minimum required capability.",
	},
	{
		ID: "dockerignore-missing", Title: "No .dockerignore in build context", Severity: "medium", Category: "dockerignore",
		Description: "A directory with a Dockerfile should have a .dockerignore so secrets, VCS data and caches are not sent to the daemon or copied by a broad COPY.",
	},
	{
		ID: "dockerignore-git", Title: ".dockerignore does not exclude .git", Severity: "medium", Category: "dockerignore",
		Description: "Exclude .git from the build context to avoid leaking history and metadata and to reduce context size.",
	},
	{
		ID: "dockerignore-env", Title: ".dockerignore does not exclude .env files", Severity: "low", Category: "dockerignore",
		Description: "Exclude .env files from the build context so local secrets are not sent to the Docker daemon.",
	},
}

// ByID indexes rules by id.
var ByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, rule := range Rules {
		m[rule.ID] = rule
	}
	return m
}()
