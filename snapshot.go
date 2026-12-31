package main

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"time"
)

// ---------------------------------------------------------------------------
// Snapshot save / load / growth diff
// ---------------------------------------------------------------------------

type snapEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir"`
}

type snapshot struct {
	Root    string      `json:"root"`
	Created string      `json:"created"`
	Total   int64       `json:"total"`
	Entries []snapEntry `json:"entries"`
}

func makeSnapshot(root *node) *snapshot {
	s := &snapshot{Root: root.path, Created: time.Now().Format(time.RFC3339), Total: root.size}
	for _, d := range flatten(root, true, false) {
		s.Entries = append(s.Entries, snapEntry{Path: d.path, Size: d.size, Dir: true})
	}
	return s
}

func saveSnapshot(s *snapshot, path string) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0644)
}

func loadSnapshot(path string) (*snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

type growthRow struct {
	path  string
	old   int64
	cur   int64
	delta int64
}

func growthDiff(old *snapshot, root *node) []growthRow {
	oldMap := map[string]int64{}
	for _, e := range old.Entries {
		oldMap[e.Path] = e.Size
	}
	var rows []growthRow
	for _, d := range flatten(root, true, false) {
		o := oldMap[d.path]
		if o != d.size {
			rows = append(rows, growthRow{d.path, o, d.size, d.size - o})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return absI64(rows[i].delta) > absI64(rows[j].delta) })
	return rows
}

func absI64(a int64) int64 {
	if a < 0 {
		return -a
	}
	return a
}
