package workflow

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const sample = `
name: ci
on:
  push:
    branches: [main]
  pull_request_target:
jobs:
  build:
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: tj-actions/changed-files@v45
      - uses: ./local-action
      - uses: docker://alpine:3
      - run: echo hi
  call:
    uses: octo-org/shared/.github/workflows/build.yml@main
`

func TestParse(t *testing.T) {
	wf, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pull_request_target", "push"}; !reflect.DeepEqual(wf.Triggers, want) {
		t.Errorf("triggers = %v, want %v", wf.Triggers, want)
	}
	var got []string
	for _, u := range wf.Uses {
		got = append(got, u.Job+" "+u.Target+" "+u.Ref+" "+u.RefType)
	}
	want := []string{
		"build actions/checkout 3d3c42e5aac5ba805825da76410c181273ba90b1 sha",
		"build tj-actions/changed-files v45 mutable",
		"call octo-org/shared main mutable",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("uses =\n%v\nwant\n%v", got, want)
	}
}

func TestTriggerForms(t *testing.T) {
	cases := map[string]string{
		"on: push\njobs: {}":                      ",push,",
		"on: [push, pull_request]\njobs: {}":      ",pull_request,push,",
		"\"on\":\n  workflow_dispatch:\njobs: {}": ",workflow_dispatch,",
		"name: no triggers\njobs: {}":             "",
	}
	for src, want := range cases {
		wf, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if got := TriggerColumn(wf.Triggers); got != want {
			t.Errorf("%q: got %q, want %q", src, got, want)
		}
	}
}

func TestAddedUsesCountsDuplicates(t *testing.T) {
	oldWF := &Workflow{Uses: []Uses{{Raw: "a/b@v1"}}}
	newWF := &Workflow{Uses: []Uses{{Raw: "a/b@v1"}, {Raw: "a/b@v1"}, {Raw: "c/d@v2"}}}
	got := AddedUses(oldWF, newWF)
	if len(got) != 2 || got[0].Raw != "a/b@v1" || got[1].Raw != "c/d@v2" {
		t.Errorf("got %+v", got)
	}
}

func TestAddedLines(t *testing.T) {
	oldC := "a\r\nb\r\n"
	newC := "a\nb\nenv:\n  T: ${{ secrets.T }}\n\nb\n"
	got := AddedLines(oldC, newC)
	want := []string{"env:", "  T: ${{ secrets.T }}", "b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestOwnWorkflowsArePinned is Mimamori checking its own CI with its own
// parser: every action must be pinned to a commit SHA, and no workflow may use
// pull_request_target (which runs fork code with the base repo's secrets).
func TestOwnWorkflowsArePinned(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.y*ml"))
	if len(files) == 0 {
		t.Fatal("no workflow files found under .github/workflows")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		wf, err := Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, tr := range wf.Triggers {
			if tr == "pull_request_target" {
				t.Errorf("%s: pull_request_target is not allowed", f)
			}
		}
		for _, u := range wf.Uses {
			if u.RefType != "sha" {
				t.Errorf("%s: %q is not pinned to a 40-character commit SHA", f, u.Raw)
			}
		}
		if !strings.Contains(string(b), "permissions:") {
			t.Errorf("%s: set an explicit permissions: block", f)
		}
	}
}
