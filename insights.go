package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// Part 5 — age/permission/owner summaries, hot directories, empty dirs,
// compression estimates, storage categories, drill-down, recommendations.
// ---------------------------------------------------------------------------

func ageHistogram(root *node) []KV {
	buckets := []struct {
		label string
		max   time.Duration
	}{
		{"< 1 day", 24 * time.Hour},
		{"1-7 days", 7 * 24 * time.Hour},
		{"1-4 weeks", 30 * 24 * time.Hour},
		{"1-6 months", 182 * 24 * time.Hour},
		{"6-12 months", 365 * 24 * time.Hour},
		{"1-2 years", 2 * 365 * 24 * time.Hour},
		{"> 2 years", 1 << 62},
	}
	counts := make([]int64, len(buckets))
	bytesB := make([]int64, len(buckets))
	for _, f := range flatten(root, false, true) {
		age := time.Since(f.modTime)
		for i, b := range buckets {
			if age < b.max {
				counts[i]++
				bytesB[i] += f.size
				break
			}
		}
	}
	var maxC int64 = 1
	for _, c := range counts {
		if c > maxC {
			maxC = c
		}
	}
	var out []KV
	for i, b := range buckets {
		out = append(out, KV{b.label, fmt.Sprintf("%6s files %-10s %s", commaInt(counts[i]), humanBytes(bytesB[i]), asciiBar(float64(counts[i])/float64(maxC), 18))})
	}
	return out
}

// ---------------------------------------------------------------------------
// Permission + ownership summary
// ---------------------------------------------------------------------------

type permSummary struct {
	worldWritable int64
	setuid        int64
	setgid        int64
	executable    int64
	symlinks      int64
}

func permissionSummary(root *node) permSummary {
	var p permSummary
	for _, n := range flatten(root, false, false) {
		m := n.mode
		if m&0002 != 0 {
			p.worldWritable++
		}
		if m&os.ModeSetuid != 0 {
			p.setuid++
		}
		if m&os.ModeSetgid != 0 {
			p.setgid++
		}
		if !n.isDir && m&0111 != 0 {
			p.executable++
		}
		if m&os.ModeSymlink != 0 {
			p.symlinks++
		}
	}
	return p
}

func ownerSummary(root *node) ([]KV, bool) {
	uidCount := map[uint32]int64{}
	uidBytes := map[uint32]int64{}
	ok := false
	for _, n := range flatten(root, false, true) {
		fi, err := os.Lstat(n.path)
		if err != nil {
			continue
		}
		st, good := fi.Sys().(*syscall.Stat_t)
		if !good {
			continue
		}
		ok = true
		uidCount[st.Uid]++
		uidBytes[st.Uid] += n.size
	}
	if !ok {
		return nil, false
	}
	type ub struct {
		uid   uint32
		count int64
		bytes int64
	}
	var list []ub
	for u, c := range uidCount {
		list = append(list, ub{u, c, uidBytes[u]})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].bytes > list[j].bytes })
	var out []KV
	for i, x := range list {
		if i >= 10 {
			break
		}
		out = append(out, KV{"uid " + strconv.FormatUint(uint64(x.uid), 10), fmt.Sprintf("%s files, %s", commaInt(x.count), humanBytes(x.bytes))})
	}
	return out, true
}

// ---------------------------------------------------------------------------
// Hot directories (by immediate file count) + empty dirs
// ---------------------------------------------------------------------------

func hotDirectories(root *node, n int) []*node {
	dirs := flatten(root, true, false)
	sort.Slice(dirs, func(i, j int) bool {
		return directFileCount(dirs[i]) > directFileCount(dirs[j])
	})
	if len(dirs) > n {
		dirs = dirs[:n]
	}
	return dirs
}

func directFileCount(n *node) int {
	c := 0
	for _, ch := range n.children {
		if !ch.isDir {
			c++
		}
	}
	return c
}

func emptyDirectories(root *node) []string {
	var out []string
	for _, d := range flatten(root, true, false) {
		if len(d.children) == 0 {
			out = append(out, d.path)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Compression potential estimate (heuristic by extension)
// ---------------------------------------------------------------------------

type compHint struct {
	ext   string
	ratio float64 // estimated compressed/original
	note  string
}

var compressTable = []compHint{
	{".log", 0.12, "text logs compress ~8x"},
	{".txt", 0.30, "plain text"},
	{".csv", 0.20, "tabular text compresses well"},
	{".json", 0.15, "structured text compresses well"},
	{".xml", 0.15, "verbose markup compresses well"},
	{".sql", 0.18, "dumps compress well"},
	{".html", 0.22, "markup"},
	{".bmp", 0.25, "uncompressed raster"},
	{".wav", 0.60, "PCM audio -> FLAC"},
	{".tar", 0.45, "uncompressed archive"},
	{".jpg", 0.98, "already compressed"},
	{".png", 0.95, "already compressed"},
	{".mp4", 0.99, "already compressed"},
	{".zip", 1.00, "already compressed"},
	{".gz", 1.00, "already compressed"},
}

func compRatio(ext string) (float64, string, bool) {
	ext = strings.ToLower(ext)
	for _, c := range compressTable {
		if c.ext == ext {
			return c.ratio, c.note, true
		}
	}
	return 0, "", false
}

func compressionEstimate(root *node) (int64, int64) {
	var original, estimated int64
	for _, f := range flatten(root, false, true) {
		r, _, ok := compRatio(filepath.Ext(f.name))
		if !ok || r > 0.8 {
			continue // unknown or packed already: no promise
		}
		original += f.size
		estimated += int64(float64(f.size) * r)
	}
	return original, estimated
}

// ---------------------------------------------------------------------------
// Storage category classification
// ---------------------------------------------------------------------------

var storageCategories = map[string]string{
	".mp4": "media", ".mov": "media", ".mkv": "media", ".avi": "media", ".mp3": "media", ".flac": "media", ".wav": "media",
	".jpg": "images", ".jpeg": "images", ".png": "images", ".gif": "images", ".heic": "images", ".raw": "images", ".webp": "images",
	".pdf": "documents", ".docx": "documents", ".xlsx": "documents", ".pptx": "documents", ".txt": "documents", ".md": "documents",
	".zip": "archives", ".tar": "archives", ".gz": "archives", ".7z": "archives", ".rar": "archives", ".iso": "archives",
	".go": "code", ".py": "code", ".js": "code", ".ts": "code", ".c": "code", ".cpp": "code", ".java": "code", ".rs": "code",
	".log": "logs", ".out": "logs", ".err": "logs",
	".db": "data", ".sqlite": "data", ".sql": "data", ".csv": "data", ".json": "data", ".parquet": "data",
}

func categorize(root *node) []KV {
	agg := map[string]int64{}
	for _, f := range flatten(root, false, true) {
		cat := storageCategories[strings.ToLower(filepath.Ext(f.name))]
		if cat == "" {
			cat = "other"
		}
		agg[cat] += f.size
	}
	type cw struct {
		c string
		v int64
	}
	var list []cw
	for c, v := range agg {
		list = append(list, cw{c, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v })
	var out []KV
	for _, x := range list {
		frac := 0.0
		if root.size > 0 {
			frac = float64(x.v) / float64(root.size)
		}
		out = append(out, KV{x.c, fmt.Sprintf("%-10s %s", humanBytes(x.v), asciiBar(frac, 16))})
	}
	return out
}

// ---------------------------------------------------------------------------
// Recommendations
// ---------------------------------------------------------------------------

func recommendations(root *node, cfg duConfig) []string {
	var recs []string
	ps := pruneSuggestions(root, maxI64(root.size/100, 1024*1024))
	if len(ps) > 0 {
		var t int64
		for _, p := range ps {
			t += p.size
		}
		recs = append(recs, fmt.Sprintf("Prune %d cache/build/old directories to reclaim up to %s.", len(ps), humanBytes(t)))
	}
	orig, est := compressionEstimate(root)
	if orig > 0 && est < orig*8/10 {
		recs = append(recs, fmt.Sprintf("Compressing text-like files could save ~%s (est %s -> %s).", humanBytes(orig-est), humanBytes(orig), humanBytes(est)))
	}
	smallN, _ := smallFileCount(root, 4096)
	if smallN > 5000 {
		recs = append(recs, fmt.Sprintf("Archive the %s tiny files into a tarball to cut inode pressure and speed backups.", commaInt(smallN)))
	}
	p := permissionSummary(root)
	if p.worldWritable > 0 {
		recs = append(recs, fmt.Sprintf("Review %d world-writable items for tampering risk.", p.worldWritable))
	}
	if len(recs) == 0 {
		recs = append(recs, "Storage looks healthy — no major reclaim opportunities detected.")
	}
	return recs
}
