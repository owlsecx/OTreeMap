package main

import (
	"fmt"
	"sort"
	"strconv"
)

// ---------------------------------------------------------------------------
// Part 6 — size percentiles, same-name detection, best-practice reference.
// ---------------------------------------------------------------------------

func sizePercentiles(root *node) []KV {
	files := flatten(root, false, true)
	if len(files) == 0 {
		return nil
	}
	sizes := make([]int64, len(files))
	for i, f := range files {
		sizes[i] = f.size
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	pct := func(p float64) int64 {
		idx := int(p / 100 * float64(len(sizes)-1))
		return sizes[idx]
	}
	var total int64
	for _, s := range sizes {
		total += s
	}
	mean := total / int64(len(sizes))
	return []KV{
		{"count", commaInt(int64(len(sizes)))},
		{"min", humanBytes(sizes[0])},
		{"p25", humanBytes(pct(25))},
		{"median", humanBytes(pct(50))},
		{"p75", humanBytes(pct(75))},
		{"p90", humanBytes(pct(90))},
		{"p99", humanBytes(pct(99))},
		{"max", humanBytes(sizes[len(sizes)-1])},
		{"mean", humanBytes(mean)},
	}
}

// sameNameGroups finds identically-named files scattered across directories
// (distinct from content de-duplication; this is a naming/organisation view).
func sameNameGroups(root *node) map[string][]string {
	byName := map[string][]string{}
	for _, f := range flatten(root, false, true) {
		byName[f.name] = append(byName[f.name], f.path)
	}
	out := map[string][]string{}
	for n, paths := range byName {
		if len(paths) > 1 {
			out[n] = paths
		}
	}
	return out
}

func topExtensionsByCount(root *node, n int) []extAgg {
	es := extensionStats(root)
	sort.Slice(es, func(i, j int) bool { return es[i].count > es[j].count })
	if len(es) > n {
		es = es[:n]
	}
	return es
}

type bestPractice struct {
	topic string
	note  string
}

var bestPractices = []bestPractice{
	{"caches", "node_modules, __pycache__, target, build and .cache are regenerable — safe to delete."},
	{"logs", "Cap and rotate logs with logrotate; unrotated logs grow unbounded."},
	{"media", "Media (video/photos) usually dominates usage; move cold media to archive storage."},
	{"tiny files", "Thousands of <4K files waste inodes and slow backups; archive them into tarballs."},
	{"old data", "Files untouched for >1 year are archive candidates; snapshot before deleting."},
	{"permissions", "World-writable large directories are tampering risks; chmod o-w."},
	{"compression", "Text/log/CSV/JSON compress 5-8x; compress cold text data."},
	{"snapshots", "Take periodic snapshots (--snapshot) to track growth and spot runaway dirs."},
	{"VM/disk images", "iso/vmdk/img files are huge; consider thin provisioning or external storage."},
	{"duplicates", "Pair OTreeMap with ODedupe to reclaim byte-identical copies."},
}

func printBestPractices() {
	fmt.Println("  " + col("Disk-usage best practices", R+B))
	rows := [][]string{}
	for _, b := range bestPractices {
		rows = append(rows, []string{b.topic, truncStr(b.note, 60)})
	}
	table([]string{"TOPIC", "GUIDANCE"}, rows)
}

func tuiPercentiles() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	kv := sizePercentiles(lastRoot)
	if kv == nil {
		okMsg("no files")
	} else {
		kvTable(kv)
	}
	pause()
}

func tuiSameName() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	g := sameNameGroups(lastRoot)
	if len(g) == 0 {
		okMsg("no repeated file names")
		pause()
		return
	}
	// show the ones with most copies
	type nc struct {
		name  string
		count int
	}
	var list []nc
	for n, p := range g {
		list = append(list, nc{n, len(p)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].count > list[j].count })
	rows := [][]string{}
	for i, x := range list {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{strconv.Itoa(x.count), truncStr(x.name, 40)})
	}
	table([]string{"COPIES", "FILENAME"}, rows)
	pause()
}

func tuiBestPractices() {
	clear()
	banner()
	printBestPractices()
	pause()
}
