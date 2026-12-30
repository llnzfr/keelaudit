package compose

import (
	"reflect"
	"testing"
)

const sample = `version: "3.9"
services:
  web:
    image: "nginx:1.27" # pinned
    privileged: yes
    environment:
      - PASSWORD=secret
      - SAFE=${SAFE}
    volumes:
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
    cap_add:
      - SYS_ADMIN
      - NET_BIND_SERVICE
  db:
    image: postgres
    user: "1000:1000"
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}
      DEBUG: "true"
networks:
  default:
    name: app
`

func TestParseServicesAndValues(t *testing.T) {
	file, err := Parse(sample)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(file.Services) != 2 {
		t.Fatalf("services = %d, want 2", len(file.Services))
	}
	web := file.Services[0]
	if web.Name != "web" || web.Line != 3 {
		t.Fatalf("unexpected web metadata: %+v", web)
	}
	if web.Node.Get("image").ScalarValue() != "nginx:1.27" {
		t.Fatalf("image = %q", web.Node.Get("image").ScalarValue())
	}
	if b, ok := web.Node.Get("privileged").BoolValue(); !ok || !b {
		t.Fatal("privileged should parse as true")
	}
	env := web.Node.Get("environment")
	wantEnv := []string{"PASSWORD=secret", "SAFE=${SAFE}"}
	if got := env.Values(); !reflect.DeepEqual(got, wantEnv) {
		t.Fatalf("env values = %#v, want %#v", got, wantEnv)
	}
	volumes := web.Node.Get("volumes")
	if volumes.Kind != KindList || len(volumes.List) != 1 || volumes.List[0].Kind != KindMap {
		t.Fatalf("volumes = %+v", volumes)
	}
	volume := volumes.List[0]
	if volume.Get("type").ScalarValue() != "bind" || volume.Get("source").ScalarValue() != "/var/run/docker.sock" {
		t.Fatalf("volume mapping = %+v", volume)
	}
	if got := web.Node.Get("cap_add").Values(); !reflect.DeepEqual(got, []string{"SYS_ADMIN", "NET_BIND_SERVICE"}) {
		t.Fatalf("cap_add = %#v", got)
	}
	db := file.Services[1]
	if db.Name != "db" || db.Node.Get("user").ScalarValue() != "1000:1000" {
		t.Fatalf("db = %+v", db)
	}
	dbEnv := db.Node.Get("environment")
	if dbEnv.Kind != KindMap || dbEnv.Get("POSTGRES_PASSWORD").ScalarValue() != "${DB_PASSWORD}" {
		t.Fatalf("db env = %+v", dbEnv)
	}
	if dbEnv.Get("DEBUG").Line != 21 {
		t.Fatalf("DEBUG line = %d, want 21", dbEnv.Get("DEBUG").Line)
	}
}

func TestParseFlowListAndInlineComments(t *testing.T) {
	file, err := Parse("services:\n  app:\n    image: nginx:1.27\n    cap_add: [NET_ADMIN, SYS_PTRACE] # risky\n    command: echo \"# not a comment\"\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	app := file.Services[0].Node
	if got := app.Get("cap_add").Values(); !reflect.DeepEqual(got, []string{"NET_ADMIN", "SYS_PTRACE"}) {
		t.Fatalf("cap_add = %#v", got)
	}
	if got := app.Get("command").ScalarValue(); got != `echo "# not a comment"` {
		t.Fatalf("command = %q", got)
	}
}

func TestParseBooleansAndGetNil(t *testing.T) {
	file, err := Parse("services:\n  app:\n    privileged: \"false\"\n    stdin_open: on\n    image: x:1\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	node := file.Services[0].Node
	if b, ok := node.Get("privileged").BoolValue(); !ok || b {
		t.Fatal("privileged string false should be false")
	}
	if b, ok := node.Get("stdin_open").BoolValue(); !ok || !b {
		t.Fatal("on should be true")
	}
	if _, ok := node.Get("missing").BoolValue(); ok {
		t.Fatal("nil node BoolValue should return ok=false")
	}
	var nilNode *Node
	if nilNode.Get("x") != nil || nilNode.ScalarValue() != "" || nilNode.Values() != nil {
		t.Fatal("nil node helpers should be safe")
	}
}

func TestParseScalarServiceValuesAndEmptyChildren(t *testing.T) {
	file, err := Parse("services:\n  app:\n    image: x:1\n    labels:\n    environment: []\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	app := file.Services[0].Node
	if app.Get("labels").ScalarValue() != "" || app.Get("environment").Kind != KindList || len(app.Get("environment").List) != 0 {
		t.Fatalf("unexpected empty children: %+v", app)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []string{
		"",
		"# only comments\n",
		"version: '3'\n",
		"services: []\n",
		"- just\n- a list\n",
		"  services:\n    app:\n      image: x\n",
		"services:\n\tapp:\n\t\timage: x\n",
		"services:\n  app:\n    image x\n",
		"services:\n  app:\n    image: x\n      extra: y\n",
	}
	for _, content := range cases {
		if _, err := Parse(content); err == nil {
			t.Errorf("expected error for %q", content)
		}
	}
}

func TestParseServiceWithoutServicesIsError(t *testing.T) {
	if _, err := Parse("networks:\n  default:\n    name: x\n"); err == nil {
		t.Fatal("expected error for missing services")
	}
}
