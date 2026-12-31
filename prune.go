package main

import (
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Prune suggestions
// ---------------------------------------------------------------------------

type pruneSuggestion struct {
	path   string
	size   int64
	reason string
	age    time.Duration
}

var cacheDirNames = []string{"node_modules", ".cache", "cache", "tmp", ".tmp", "__pycache__", ".gradle", ".m2", "target", "build", "dist", ".venv", "venv", ".npm", ".cargo", "Downloads"}

func isCacheLike(name string) bool {
	low := strings.ToLower(name)
	for _, c := range cacheDirNames {
		if low == strings.ToLower(c) {
			return true
		}
	}
	return false
}

func pruneSuggestions(root *node, minSize int64) []pruneSuggestion {
	var out []pruneSuggestion
	for _, d := range flatten(root, true, false) {
		if d.size < minSize {
			continue
		}
		age := time.Since(d.modTime)
		switch {
		case isCacheLike(d.name):
			out = append(out, pruneSuggestion{d.path, d.size, "cache/build directory — usually regenerable", age})
		case age > 365*24*time.Hour && d.size > minSize*4:
			out = append(out, pruneSuggestion{d.path, d.size, "large and untouched for over a year", age})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].size > out[j].size })
	return out
}
