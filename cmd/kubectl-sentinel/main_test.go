/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kavinduxo/sentinel-operator/internal/access"
)

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsage(t *testing.T) {
	if code, out, _ := runCLI(); code != exitOK || !strings.Contains(out, "who-can-read") {
		t.Fatalf("help: code %d, output %q", code, out)
	}
	if code, _, _ := runCLI("nope"); code != exitUsage {
		t.Fatalf("unknown command: code %d", code)
	}
	if code, _, _ := runCLI("who-can-read"); code != exitUsage {
		t.Fatalf("missing secret: code %d", code)
	}
	if code, _, _ := runCLI("who-can-read", "x", "-o", "yaml", "-f", "testdata/chart.yaml"); code != exitUsage {
		t.Fatalf("bad output: code %d", code)
	}
	if code, _, _ := runCLI("who-can-read", "x", "--allow", "robot:x", "-f", "testdata/chart.yaml"); code != exitUsage {
		t.Fatalf("bad --allow: code %d", code)
	}
	if code, _, _ := runCLI("who-can-read", "x", "-f", "testdata/missing.yaml"); code != exitError {
		t.Fatalf("missing file: code %d", code)
	}
}

func TestOfflineTable(t *testing.T) {
	// Flags after the Secret name, as with kubectl.
	code, out, errOut := runCLI("who-can-read", "shop-db", "-n", "shop", "-f", "testdata/chart.yaml")
	if code != exitOK {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	for _, want := range []string{
		"Secret shop/shop-db: 3 readers",
		"2 unreviewed",
		"ServiceAccount shop/shop-api",
		"get, list, watch on the Secret via RoleBinding shop/shop-api -> Role shop/shop-api",
		"ServiceAccount shop/shop-migrator",
		"create jobs.batch",
		"1 platform and cluster-admin readers hidden",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "system:masters") {
		t.Errorf("platform readers should be hidden without --all:\n%s", out)
	}

	_, out, _ = runCLI("who-can-read", "-n", "shop", "--all", "-o", "wide", "-f", "testdata/chart.yaml", "shop-db")
	if !strings.Contains(out, "Group system:masters") || !strings.Contains(out, "exec into") {
		t.Errorf("--all -o wide should list platform readers and every path:\n%s", out)
	}
}

func TestOfflineAllowAndFail(t *testing.T) {
	args := []string{"who-can-read", "shop-db", "-n", "shop", "-f", "testdata/chart.yaml", "--fail-on-unexpected"}
	code, out, _ := runCLI(append(args, "--allow", "sa:shop-api")...)
	if code != exitUnexpected {
		t.Fatalf("migrator is still unexpected: want exit %d, got %d\n%s", exitUnexpected, code, out)
	}
	if !strings.Contains(out, "Allowed") || !strings.Contains(out, "1 unexpected") {
		t.Errorf("expected shop-api Allowed and one unexpected:\n%s", out)
	}

	code, out, _ = runCLI(append(args, "--allow", "sa:shop-api", "--allow", "serviceaccount:shop/shop-migrator")...)
	if code != exitOK {
		t.Fatalf("everything allowed: want exit 0, got %d\n%s", code, out)
	}
}

func TestOfflineJSON(t *testing.T) {
	code, out, errOut := runCLI("who-can-read", "shop-db", "-n", "shop", "-o", "json", "-f", "testdata/chart.yaml")
	if code != exitOK {
		t.Fatalf("code %d: %s", code, errOut)
	}
	var rep access.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.Target.Name != "shop-db" || len(rep.Readers) != 3 || rep.Counts[access.ClassUnreviewed] != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestParseSubjects(t *testing.T) {
	got, err := parseSubjects([]string{"sa:prod/app", "sa:app", "user:alice", "group:devs"})
	if err != nil {
		t.Fatal(err)
	}
	want := []access.Subject{
		{Kind: "ServiceAccount", Namespace: "prod", Name: "app"},
		{Kind: "ServiceAccount", Name: "app"},
		{Kind: "User", Name: "alice"},
		{Kind: "Group", Name: "devs"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"alice", "sa:", "robot:x"} {
		if _, err := parseSubjects([]string{bad}); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}
