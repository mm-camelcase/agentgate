package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// maxSourceLines keeps each command in its own file. main.go once held all of
// them and passed 1,000 lines.
const maxSourceLines = 400

func TestCommandFilesStaySmall(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		if lines := bytes.Count(src, []byte("\n")); lines > maxSourceLines {
			t.Errorf("cmd/agentgate/%s has %d lines, the limit is %d: give the command or its helpers a file of their own", file, lines, maxSourceLines)
		}
	}
	if checked == 0 {
		t.Fatal("no source files found to check")
	}
}
