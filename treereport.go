package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Report builder
// ---------------------------------------------------------------------------

var bigLogExts = []string{".log", ".log.1", ".out", ".err"}

func buildReport(root *node, cfg duConfig, warns []string) *Report {
	r := newReport(cfg.root)
	md := maxDepth(root)
	smallN, smallB := smallFileCount(root, 4096)
	r.Stats = append(r.Stats,
		KV{"root", cfg.root},
		KV{"total_size", humanBytes(root.size)},
		KV{"files", commaInt(root.count)},
		KV{"directories", commaInt(root.dirs)},
		KV{"max_depth", strconv.Itoa(md)},
		KV{"small_files_<4K", fmt.Sprintf("%s (%s)", commaInt(smallN), humanBytes(smallB))},
	)
	// biggest child share
	if len(root.children) > 0 && root.size > 0 {
		top := root.children[0]
		share := float64(top.size) / float64(root.size)
		r.Stats = append(r.Stats, KV{"largest_child", fmt.Sprintf("%s (%.0f%%)", top.name, share*100)})
		if share > 0.7 {
			r.Findings = append(r.Findings, Finding{ID: "TM-DOMINANT-DIR", Title: "One directory dominates usage",
				Severity: "LOW", Category: "distribution", Score: 2.0,
				Description: fmt.Sprintf("'%s' accounts for %.0f%% of all bytes; most reclaim potential is concentrated there.", top.name, share*100),
				Location:    top.path})
		}
	}
	// many tiny files
	if root.count > 0 && float64(smallN)/float64(root.count) > 0.6 && root.count > 1000 {
		r.Findings = append(r.Findings, Finding{ID: "TM-MANY-SMALL", Title: "Large number of tiny files",
			Severity: "LOW", Category: "inode", Score: 2.5,
			Description: fmt.Sprintf("%s files (%.0f%%) are under 4K; these waste inodes and slow backups even though bytes are modest.", commaInt(smallN), 100*float64(smallN)/float64(root.count))})
	}
	// deep nesting
	if md > 20 {
		r.Findings = append(r.Findings, Finding{ID: "TM-DEEP-NESTING", Title: "Very deep directory nesting",
			Severity: "INFO", Category: "structure", Score: 0.5,
			Description: fmt.Sprintf("Maximum depth is %d; deeply nested trees (often node_modules-style) complicate tooling and backup.", md)})
	}
	// cache/prune candidates
	ps := pruneSuggestions(root, maxI64(root.size/100, 1024*1024))
	var pruneTotal int64
	for _, p := range ps {
		pruneTotal += p.size
	}
	if len(ps) > 0 {
		r.Stats = append(r.Stats, KV{"prunable_candidates", fmt.Sprintf("%d (%s)", len(ps), humanBytes(pruneTotal))})
		r.Findings = append(r.Findings, Finding{ID: "TM-PRUNABLE", Title: "Reclaimable cache/build directories found",
			Severity: "MEDIUM", Category: "storage", Score: 4.0,
			Description: fmt.Sprintf("%d cache/build/old directories totalling %s may be safely removable.", len(ps), humanBytes(pruneTotal)),
			Remediation: "Review prune suggestions; regenerable caches can usually be deleted.",
			Evidence:    ps[0].path})
	}
	// large logs
	for _, f := range flatten(root, false, true) {
		e := strings.ToLower(filepath.Ext(f.name))
		for _, le := range bigLogExts {
			if e == le && f.size > 100*1024*1024 {
				r.Findings = append(r.Findings, Finding{ID: "TM-HUGE-LOG", Title: "Oversized log file",
					Severity: "MEDIUM", Category: "logging", Score: 4.0, ATTCK: []string{"T1070"},
					Description: fmt.Sprintf("Log file is %s; unrotated logs waste space and can hide tampering.", humanBytes(f.size)),
					Location:    f.path, Remediation: "Enable logrotate / size-capped rotation."})
				break
			}
		}
	}
	// world-writable big dirs
	for _, d := range flatten(root, true, false) {
		if d.mode&0002 != 0 && d.size > 10*1024*1024 {
			r.Findings = append(r.Findings, Finding{ID: "TM-WW-DIR", Title: "World-writable large directory",
				Severity: "MEDIUM", Category: "permissions", Score: 5.0, ATTCK: []string{"T1222.002"},
				Description: fmt.Sprintf("World-writable directory holding %s; anyone can add/replace files.", humanBytes(d.size)),
				Location:    d.path, Remediation: "chmod o-w and audit contents."})
			break
		}
	}
	if p := permissionSummary(root); p.worldWritable > 0 || p.setuid > 0 {
		r.Stats = append(r.Stats, KV{"world_writable", commaInt(p.worldWritable)}, KV{"setuid_items", commaInt(p.setuid)})
	}
	r.Stats = append(r.Stats, KV{"age_spread", ageSpreadLabel(root)})
	for _, c := range categorize(root) {
		r.Stats = append(r.Stats, KV{"cat:" + c.K, c.V})
	}
	if orig, est := compressionEstimate(root); orig > 0 && est < orig*8/10 {
		r.Findings = append(r.Findings, Finding{ID: "TM-COMPRESSIBLE", Title: "Significant compression opportunity",
			Severity: "INFO", Category: "storage", Score: 0.5,
			Description: fmt.Sprintf("Text-like files could compress from %s to ~%s (save %s).", humanBytes(orig), humanBytes(est), humanBytes(orig-est))})
	}
	for _, rc := range recommendations(root, cfg) {
		if len(r.Notes) < 20 {
			r.Notes = append(r.Notes, "advice: "+rc)
		}
	}
	for _, w := range warns {
		if len(r.Notes) < 25 {
			r.Notes = append(r.Notes, w)
		}
	}
	return r
}

func maxI64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// top-N rows for TUI
func largestRows(root *node, dirsOnly, filesOnly bool, n int) [][]string {
	rows := [][]string{}
	for _, x := range largestNodes(root, dirsOnly, filesOnly, n) {
		share := 0.0
		if root.size > 0 {
			share = float64(x.size) / float64(root.size)
		}
		rows = append(rows, []string{humanBytes(x.size), asciiBar(share, 14), truncStr(x.path, 50)})
	}
	return rows
}
