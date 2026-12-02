package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Part 8 — indented outline view and two-directory comparison.
// ---------------------------------------------------------------------------

func outlineView(n *node, maxDepth int, maxChildren int) string {
	var b strings.Builder
	var rec func(x *node, depth int)
	rec = func(x *node, depth int) {
		if depth > maxDepth {
			return
		}
		indent := strings.Repeat("  ", depth)
		marker := "\u2500"
		if x.isDir {
			marker = "\u25b8"
		}
		b.WriteString(fmt.Sprintf("%s%s %-30s %10s\n", indent, marker, truncStr(x.name, 30), humanBytes(x.size)))
		if !x.isDir {
			return
		}
		shown := 0
		for _, c := range x.children {
			if shown >= maxChildren {
				b.WriteString(indent + "  \u2026 (more)\n")
				break
			}
			rec(c, depth+1)
			shown++
		}
	}
	rec(n, 0)
	return b.String()
}

func tuiOutline() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	fmt.Print(treemapLegend())
	fmt.Println()
	fmt.Print(outlineView(lastRoot, 3, 8))
	pause()
}

type dirCompare struct {
	path  string
	aSize int64
	bSize int64
}

func compareTrees(a, b *node) []dirCompare {
	aMap := map[string]int64{}
	for _, d := range flatten(a, true, false) {
		rel, _ := filepath.Rel(a.path, d.path)
		aMap[rel] = d.size
	}
	var out []dirCompare
	for _, d := range flatten(b, true, false) {
		rel, _ := filepath.Rel(b.path, d.path)
		if as, ok := aMap[rel]; ok && as != d.size {
			out = append(out, dirCompare{rel, as, d.size})
		}
	}
	sort.Slice(out, func(i, j int) bool { return absI64(out[i].bSize-out[i].aSize) > absI64(out[j].bSize-out[j].aSize) })
	return out
}

func tuiCompareTrees() {
	clear()
	banner()
	a := prompt("first directory")
	bp := prompt("second directory")
	ra, _, _ := buildTree(defaultDU(a))
	rb, _, _ := buildTree(defaultDU(bp))
	cmp := compareTrees(ra, rb)
	if len(cmp) == 0 {
		okMsg("directories have identical structure sizes")
		pause()
		return
	}
	rows := [][]string{}
	for i, c := range cmp {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{humanBytes(c.aSize), humanBytes(c.bSize), truncStr(c.path, 40)})
	}
	table([]string{"A", "B", "SUBDIR"}, rows)
	pause()
}

// freeSpaceContext reports the share of the scan relative to common thresholds.
func freeSpaceContext(root *node) []KV {
	gb := func(n int64) float64 { return float64(n) / (1 << 30) }
	total := gb(root.size)
	return []KV{
		{"total_gb", fmt.Sprintf("%.2f", total)},
		{"fills_1gb_quota", fmt.Sprintf("%.0f%%", clampF(total/1.0*100, 0, 999))},
		{"fills_10gb_quota", fmt.Sprintf("%.0f%%", clampF(total/10.0*100, 0, 999))},
		{"fills_100gb_quota", fmt.Sprintf("%.1f%%", clampF(total/100.0*100, 0, 999))},
	}
}

func tuiQuota() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	kvTable(freeSpaceContext(lastRoot))
	pause()
}

// biggestExtensionSummary returns a one-line headline of the dominant file type.
func biggestExtensionSummary(root *node) string {
	es := extensionStats(root)
	if len(es) == 0 {
		return "no files"
	}
	top := es[0]
	share := 0.0
	if root.size > 0 {
		share = float64(top.bytes) / float64(root.size)
	}
	return fmt.Sprintf("%s dominates with %s across %s files (%.0f%% of bytes)",
		top.ext, humanBytes(top.bytes), commaInt(top.count), share*100)
}

// headline prints the dominant file-type summary for the last scan.
func headline(root *node) string {
	return "Summary: " + biggestExtensionSummary(root)
}

func ageSpreadLabel(root *node) string {
	files := flatten(root, false, true)
	if len(files) == 0 {
		return "n/a"
	}
	oldest := files[0].modTime
	newest := files[0].modTime
	for _, f := range files {
		if f.modTime.Before(oldest) {
			oldest = f.modTime
		}
		if f.modTime.After(newest) {
			newest = f.modTime
		}
	}
	return fmt.Sprintf("%s .. %s", oldest.Format("2006-01-02"), newest.Format("2006-01-02"))
}
