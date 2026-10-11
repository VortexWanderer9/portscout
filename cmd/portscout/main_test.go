package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunArgsVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := runArgs([]string{"version"}, &stdout, &stderr); got != 0 {
		t.Fatalf("runArgs(version) = %d, want 0", got)
	}
	if want := "portscout " + version + "\n"; stdout.String() != want {
		t.Errorf("version output = %q, want %q", stdout.String(), want)
	}
}

func TestRunArgsHelpCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := runArgs([]string{"help"}, &stdout, &stderr); got != 0 {
		t.Fatalf("runArgs(help) = %d, want 0", got)
	}
	if !strings.Contains(stderr.String(), "portscout scan [flags] <host>") {
		t.Errorf("help output missing scan usage: %s", stderr.String())
	}
}

func TestRunArgsPresetsCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := runArgs([]string{"presets"}, &stdout, &stderr); got != 0 {
		t.Fatalf("runArgs(presets) = %d, want 0", got)
	}
	if !strings.Contains(stdout.String(), "dns") || !strings.Contains(stdout.String(), "admin") || !strings.Contains(stdout.String(), "internal") {
		t.Errorf("preset output missing names: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "common") {
		t.Errorf("preset output missing 'common' preset: %s", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestRunArgsListPresetsCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := runArgs([]string{"list-presets"}, &stdout, &stderr); got != 0 {
		t.Fatalf("runArgs(list-presets) = %d, want 0", got)
	}
	for _, want := range []string{"PRESET", "COUNT", "DESCRIPTION", "common", "web"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("list-presets missing %q: %s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestRunArgsLongFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := runArgs([]string{"scan", "--ports", "invalid", "--workers", "1", "localhost"}, &stdout, &stderr)
	if got != 2 {
		t.Fatalf("runArgs(long flags) = %d, want 2", got)
	}
	if !strings.Contains(stderr.String(), "invalid port") {
		t.Errorf("error output = %q, want invalid-port error", stderr.String())
	}
}

func TestRunArgsTopFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := runArgs([]string{"scan", "--top", "3", "--workers", "1", "127.0.0.1"}, &stdout, &stderr)
	if got != 0 && got != 1 && got != 2 {
		t.Fatalf("runArgs(--top 3) = %d, want 0/1 (network error ok)", got)
	}
	if strings.Contains(stderr.String(), "cannot be combined") {
		t.Errorf("--top alone should not conflict: %s", stderr.String())
	}
}

func TestRunArgsTopConflictsWithPorts(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := runArgs([]string{"scan", "--top", "5", "-p", "22,80", "localhost"}, &stdout, &stderr)
	if got != 2 {
		t.Fatalf("runArgs(--top -p) = %d, want 2", got)
	}
	if !strings.Contains(stderr.String(), "cannot be combined") {
		t.Errorf("expected conflict error, got: %s", stderr.String())
	}
}

func TestRunArgsRandomizeFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := runArgs([]string{"scan", "--randomize", "--workers", "1", "-p", "22,80,443", "127.0.0.1"}, &stdout, &stderr)
	if got != 0 && got != 1 && got != 2 {
		t.Fatalf("runArgs(--randomize) = %d, want 0/1 (network error ok)", got)
	}
	if strings.Contains(stderr.String(), "cannot be combined") {
		t.Errorf("--randomize should not conflict: %s", stderr.String())
	}
}

func TestValidFormat(t *testing.T) {
	if !validFormat("json") || validFormat("yaml") {
		t.Error("validFormat returned an unexpected result")
	}
}

func TestValidNetwork(t *testing.T) {
	if !validNetwork("tcp6") || validNetwork("udp") {
		t.Error("validNetwork returned an unexpected result")
	}
}

func TestBoolCount(t *testing.T) {
	if got := boolCount(true, false, true); got != 2 {
		t.Errorf("boolCount() = %d, want 2", got)
	}
}
