package main

import (
	"fmt"
	"strconv"
)

// ---------------------------------------------------------------------------
// Interactive drill-down navigation
// ---------------------------------------------------------------------------

func tuiDrill() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	cur := lastRoot
	for {
		clear()
		banner()
		fmt.Println("  " + col("Drill-down: ", R+B) + col(cur.path, W))
		info(fmt.Sprintf("size %s  files %s  dirs %s", humanBytes(cur.size), commaInt(cur.count), commaInt(cur.dirs)))
		fmt.Println()
		var subdirs []*node
		for _, c := range cur.children {
			if c.isDir {
				subdirs = append(subdirs, c)
			}
		}
		if len(subdirs) > 20 {
			subdirs = subdirs[:20]
		}
		rows := [][]string{}
		for i, d := range subdirs {
			rows = append(rows, []string{strconv.Itoa(i + 1), humanBytes(d.size), truncStr(d.name, 40)})
		}
		if len(rows) > 0 {
			table([]string{"#", "SIZE", "SUBDIR"}, rows)
		} else {
			info("(no subdirectories)")
		}
		fmt.Println()
		sel := prompt("number to enter, 'u' up, 'q' quit")
		if sel == "q" {
			return
		}
		if sel == "u" {
			parent := findParent(lastRoot, cur)
			if parent != nil {
				cur = parent
			}
			continue
		}
		if n, err := strconv.Atoi(sel); err == nil && n >= 1 && n <= len(subdirs) {
			cur = subdirs[n-1]
		}
	}
}

func findParent(root, target *node) *node {
	for _, c := range root.children {
		if c == target {
			return root
		}
		if c.isDir {
			if p := findParent(c, target); p != nil {
				return p
			}
		}
	}
	return nil
}

func tuiAge() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	kvTable(ageHistogram(lastRoot))
	pause()
}

func tuiPerms() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	p := permissionSummary(lastRoot)
	kvTable([]KV{
		{"world_writable", commaInt(p.worldWritable)},
		{"setuid", commaInt(p.setuid)},
		{"setgid", commaInt(p.setgid)},
		{"executable_files", commaInt(p.executable)},
		{"symlinks", commaInt(p.symlinks)},
	})
	if ow, ok := ownerSummary(lastRoot); ok {
		fmt.Println()
		fmt.Println("  " + col("top owners", R+B))
		kvTable(ow)
	}
	pause()
}

func tuiCategories() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	kvTable(categorize(lastRoot))
	fmt.Println()
	orig, est := compressionEstimate(lastRoot)
	info(fmt.Sprintf("compression estimate: %s -> %s (save %s)", humanBytes(orig), humanBytes(est), humanBytes(orig-est)))
	pause()
}

func tuiHot() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	rows := [][]string{}
	for _, d := range hotDirectories(lastRoot, 20) {
		rows = append(rows, []string{strconv.Itoa(directFileCount(d)), truncStr(d.path, 50)})
	}
	table([]string{"FILES", "DIRECTORY"}, rows)
	fmt.Println()
	ed := emptyDirectories(lastRoot)
	info(fmt.Sprintf("empty directories: %d", len(ed)))
	pause()
}

func tuiRecommend() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	for _, r := range recommendations(lastRoot, lastCfg) {
		info(r)
	}
	pause()
}
