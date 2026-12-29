package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// maxSourceLines keeps one subject to a file. main.go once held every command
// and passed 1,000 lines. Test files are not counted.
const maxSourceLines = 400

func TestSourceFilesStaySmall(t *testing.T) {
	root := filepath.Join("..", "..")
	checked := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		checked[name] = true
		if lines := bytes.Count(src, []byte("\n")); lines > maxSourceLines {
			t.Errorf("%s has %d lines, the limit is %d: move one subject into a file of its own in the same folder", name, lines, maxSourceLines)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A walk that starts in the wrong place would pass without checking anything.
	for _, name := range []string{
		"cmd/agentgate/main.go",
		"internal/exec/executors.go",
		"internal/invoke/service.go",
		"internal/mcp/server.go",
		"internal/store/sqlite/store.go",
	} {
		if !checked[name] {
			t.Errorf("%s was not checked: if it moved, name its new place here", name)
		}
	}
}
