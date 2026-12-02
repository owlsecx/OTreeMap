package main

import (
	"path/filepath"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Extension statistics
// ---------------------------------------------------------------------------

type extAgg struct {
	ext   string
	count int64
	bytes int64
}

func extensionStats(root *node) []extAgg {
	m := map[string]*extAgg{}
	for _, f := range flatten(root, false, true) {
		e := strings.ToLower(filepath.Ext(f.name))
		if e == "" {
			e = "(none)"
		}
		if m[e] == nil {
			m[e] = &extAgg{ext: e}
		}
		m[e].count++
		m[e].bytes += f.size
	}
	var out []extAgg
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].bytes > out[j].bytes })
	return out
}

// ---------------------------------------------------------------------------
// Depth profile + small-file analysis
// ---------------------------------------------------------------------------

func depthProfile(root *node) map[int]int64 {
	m := map[int]int64{}
	for _, f := range flatten(root, false, true) {
		m[f.depth]++
	}
	return m
}

// maxDepth reports the deepest *directory* nesting level (files don't add a
// level), matching the "nested tree" notion the depth finding describes.
func maxDepth(root *node) int {
	max := 0
	for _, f := range flatten(root, true, false) {
		if f.depth > max {
			max = f.depth
		}
	}
	return max
}

func smallFileCount(root *node, threshold int64) (int64, int64) {
	var n, bytes int64
	for _, f := range flatten(root, false, true) {
		if f.size < threshold {
			n++
			bytes += f.size
		}
	}
	return n, bytes
}
