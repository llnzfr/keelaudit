package dockerfile

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseStagesAndContinuations(t *testing.T) {
	content := `# syntax=docker/dockerfile:1
ARG GLOBAL=1
FROM --platform=linux/amd64 node:22-alpine AS build
WORKDIR /app
RUN echo hello \
    && echo world
# a comment line
COPY --from=build --chown=1000:1000 /src /dst
FROM build
USER 1000
CMD ["node", "server.js"]
`
	file, err := Parse(content)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(file.Stages) != 2 {
		t.Fatalf("stages = %d, want 2", len(file.Stages))
	}
	first := file.Stages[0]
	if first.BaseImage != "node:22-alpine" || first.Alias != "build" || first.From.Line != 3 {
		t.Fatalf("unexpected first stage: %+v", first)
	}
	if first.From.Flags["platform"] != "linux/amd64" {
		t.Fatalf("platform flag = %q", first.From.Flags["platform"])
	}
	if len(first.Instructions) != 3 {
		t.Fatalf("first stage instructions = %d, want 3", len(first.Instructions))
	}
	run := first.Instructions[1]
	if run.Name != "RUN" || run.Args != "echo hello && echo world" || run.Line != 5 {
		t.Fatalf("unexpected RUN: %+v", run)
	}
	copyInstr := first.Instructions[2]
	if copyInstr.Flags["from"] != "build" || copyInstr.Flags["chown"] != "1000:1000" || copyInstr.Args != "/src /dst" {
		t.Fatalf("unexpected COPY: %+v", copyInstr)
	}
	second := file.Stages[1]
	if second.BaseImage != "build" || len(second.Instructions) != 2 || second.Instructions[0].Name != "USER" {
		t.Fatalf("unexpected second stage: %+v", second)
	}
}

func TestParseCRLFAndCaseInsensitiveInstructions(t *testing.T) {
	file, err := Parse("from alpine as base\r\nrun echo hi\r\nfrom base\r\ncmd [\"sh\"]\r\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(file.Stages) != 2 || file.Stages[0].BaseImage != "alpine" || file.Stages[0].Alias != "base" {
		t.Fatalf("unexpected stages: %+v", file.Stages)
	}
	if file.Stages[0].Instructions[0].Name != "RUN" || file.Stages[1].Instructions[0].Name != "CMD" {
		t.Fatalf("instructions not uppercased: %+v", file.Stages)
	}
}

func TestParseStartEndTagAndComments(t *testing.T) {
	file, err := Parse("FROM scratch\nENV A=1 \\\n# comment inside continuation\n    B=2\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	env := file.Stages[0].Instructions[0]
	if env.Args != "A=1 B=2" {
		t.Fatalf("args = %q, want A=1 B=2", env.Args)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse("# only comments\n"); err == nil {
		t.Fatal("expected error for empty Dockerfile")
	}
	if _, err := Parse("RUN echo hi\n"); err == nil {
		t.Fatal("expected error for missing FROM")
	}
	if _, err := Parse("FROM\n"); err == nil {
		t.Fatal("expected error for FROM without image")
	}
}

func TestSplitWords(t *testing.T) {
	got := SplitWords(`A="hello world" B='x y' C=plain D=hello\ world ""`)
	want := []string{"A=hello world", "B=x y", "C=plain", "D=hello world", ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SplitWords = %#v, want %#v", got, want)
	}
	if got := SplitWords("   "); len(got) != 0 {
		t.Fatalf("SplitWords blank = %#v", got)
	}
}

func TestParseFlags(t *testing.T) {
	flags, rest := parseFlags(`--mount=type=secret,id=token --chown="1000:1000" echo "a b"`)
	if flags["mount"] != "type=secret,id=token" || flags["chown"] != "1000:1000" {
		t.Fatalf("flags = %#v", flags)
	}
	if rest != `echo "a b"` {
		t.Fatalf("rest = %q", rest)
	}
	flags, rest = parseFlags("no flags here")
	if len(flags) != 0 || rest != "no flags here" {
		t.Fatalf("unexpected no-flag parse: %#v %q", flags, rest)
	}
	if !strings.Contains(SplitWords("a b")[0], "a") {
		t.Fatal("sanity")
	}
}
