package main

import (
	"fmt"
	"sort"
	"strconv"
)

// ---------------------------------------------------------------------------
// Part 7 — directory depth stats, same-name reporting helper, legend.
// ---------------------------------------------------------------------------

func dirDepthStats(root *node) (avg float64, max int, deepest string) {
	dirs := flatten(root, true, false)
	if len(dirs) == 0 {
		return 0, 0, ""
	}
	var sum int
	for _, d := range dirs {
		sum += d.depth
		if d.depth > max {
			max = d.depth
			deepest = d.path
		}
	}
	avg = float64(sum) / float64(len(dirs))
	return
}

func sameNameReport(root *node) []KV {
	g := sameNameGroups(root)
	type nc struct {
		name  string
		count int
	}
	var list []nc
	for n, p := range g {
		list = append(list, nc{n, len(p)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].count > list[j].count })
	var out []KV
	for i, x := range list {
		if i >= 10 {
			break
		}
		out = append(out, KV{x.name, strconv.Itoa(x.count) + " copies"})
	}
	return out
}

func treemapLegend() string {
	return "  legend: \u2591 \u2592 \u2593 \u2588  (lighter → smaller share; labels name the largest children)"
}

// densityScore rates how "cluttered" a tree is (files per directory).
func densityScore(root *node) float64 {
	if root.dirs == 0 {
		return float64(root.count)
	}
	return float64(root.count) / float64(root.dirs)
}

func tuiDepthStats() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	avg, max, deepest := dirDepthStats(lastRoot)
	kvTable([]KV{
		{"avg_dir_depth", fmt.Sprintf("%.1f", avg)},
		{"max_dir_depth", strconv.Itoa(max)},
		{"deepest_dir", truncStr(deepest, 50)},
		{"files_per_dir", fmt.Sprintf("%.1f", densityScore(lastRoot))},
	})
	pause()
}
