// Package model holds shared result types for keelaudit.
package model

// Finding is one reported rule violation.
type Finding struct {
	Rule        string `json:"rule"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	Evidence    string `json:"evidence"`
	Message     string `json:"message"`
	Fingerprint string `json:"fingerprint"`
}

// Skipped records a file that was not analyzed.
type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// ScanResult collects findings and counters for one scan run.
type ScanResult struct {
	Findings     []Finding
	FilesScanned int
	Dockerfiles  int
	ComposeFiles int
	IgnoreFiles  int
	Skipped      []Skipped
}

// Extend appends another result into this one.
func (r *ScanResult) Extend(other ScanResult) {
	r.Findings = append(r.Findings, other.Findings...)
	r.FilesScanned += other.FilesScanned
	r.Dockerfiles += other.Dockerfiles
	r.ComposeFiles += other.ComposeFiles
	r.IgnoreFiles += other.IgnoreFiles
	r.Skipped = append(r.Skipped, other.Skipped...)
}
