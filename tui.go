package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Interactive TUI
// ---------------------------------------------------------------------------

func interactive() {
	for {
		choice := menu("Disk Usage Treemap Analyzer", []string{
			"Analyze a directory",
			"ASCII treemap",
			"Largest directories",
			"Largest files",
			"Extension statistics",
			"Depth profile",
			"Prune suggestions",
			"Save snapshot",
			"Growth vs snapshot",
			"Export last report",
			"Drill-down navigator",
			"Age histogram",
			"Permissions & owners",
			"Storage categories",
			"Hot directories",
			"Recommendations",
			"Self-test",
		})
		switch strings.ToLower(choice) {
		case "h", "help", "?":
			tuiHelp()
		case "1":
			tuiAnalyze()
		case "2":
			tuiTreemap()
		case "3":
			tuiLargest(true, false)
		case "4":
			tuiLargest(false, true)
		case "5":
			tuiExt()
		case "6":
			tuiDepth()
		case "7":
			tuiPrune()
		case "8":
			tuiSnapshot()
		case "9":
			tuiGrowth()
		case "10":
			tuiExport()
		case "11":
			tuiDrill()
		case "12":
			tuiAge()
		case "13":
			tuiPerms()
		case "14":
			tuiCategories()
		case "15":
			tuiHot()
		case "16":
			tuiRecommend()
		case "17":
			clear()
			runSelfTest()
			pause()
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		default:
			warnMsg("unknown selection")
			pause()
		}
	}
}

func requireRoot() bool {
	if lastRoot == nil {
		warnMsg("analyze a directory first")
		pause()
		return false
	}
	return true
}

func tuiAnalyze() {
	clear()
	banner()
	p := prompt("directory to analyze")
	if p == "" {
		return
	}
	cfg := defaultDU(p)
	if v, err := strconv.Atoi(prompt("max depth (blank=64)")); err == nil && v > 0 {
		cfg.maxDepth = v
	}
	info("walking...")
	root, warns, err := buildTree(cfg)
	if err != nil && root.size == 0 {
		errMsg(err.Error())
		pause()
		return
	}
	lastRoot = root
	lastCfg = cfg
	lastReport = buildReport(root, cfg, warns)
	fmt.Println()
	for _, kv := range lastReport.Stats {
		info(kv.K + " = " + kv.V)
	}
	fmt.Println()
	showFindingsTUI(lastReport)
	pause()
}

func tuiTreemap() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	fmt.Print(renderTreemap(lastRoot, 72, 20))
	pause()
}

func tuiLargest(dirs, files bool) {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	table([]string{"SIZE", "SHARE", "PATH"}, largestRows(lastRoot, dirs, files, 20))
	pause()
}

func tuiExt() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	rows := [][]string{}
	for i, e := range extensionStats(lastRoot) {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{e.ext, commaInt(e.count), humanBytes(e.bytes)})
	}
	table([]string{"EXT", "FILES", "BYTES"}, rows)
	pause()
}

func tuiDepth() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	dp := depthProfile(lastRoot)
	var depths []int
	for d := range dp {
		depths = append(depths, d)
	}
	sort.Ints(depths)
	var maxC int64
	for _, c := range dp {
		if c > maxC {
			maxC = c
		}
	}
	rows := [][]string{}
	for _, d := range depths {
		rows = append(rows, []string{strconv.Itoa(d), commaInt(dp[d]), asciiBar(float64(dp[d])/float64(maxI64(maxC, 1)), 20)})
	}
	table([]string{"DEPTH", "FILES", ""}, rows)
	pause()
}

func tuiPrune() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	ps := pruneSuggestions(lastRoot, 1024*1024)
	if len(ps) == 0 {
		okMsg("no obvious prune candidates")
	} else {
		rows := [][]string{}
		for i, p := range ps {
			if i >= 20 {
				break
			}
			rows = append(rows, []string{humanBytes(p.size), truncStr(p.path, 40), truncStr(p.reason, 30)})
		}
		table([]string{"SIZE", "PATH", "REASON"}, rows)
	}
	pause()
}

func tuiSnapshot() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	p := prompt("snapshot output path")
	if p == "" {
		return
	}
	if err := saveSnapshot(makeSnapshot(lastRoot), p); err != nil {
		errMsg(err.Error())
	} else {
		okMsg("saved snapshot to " + p)
	}
	pause()
}

func tuiGrowth() {
	clear()
	banner()
	if !requireRoot() {
		return
	}
	p := prompt("baseline snapshot path")
	old, err := loadSnapshot(p)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	rows := growthDiff(old, lastRoot)
	okMsg("total delta: " + humanBytes(lastRoot.size-old.Total))
	disp := [][]string{}
	for i, g := range rows {
		if i >= 20 {
			break
		}
		sign := "+"
		if g.delta < 0 {
			sign = "-"
		}
		disp = append(disp, []string{sign + humanBytes(absI64(g.delta)), truncStr(g.path, 48)})
	}
	table([]string{"DELTA", "PATH"}, disp)
	pause()
}

func tuiExport() {
	clear()
	banner()
	if lastReport == nil {
		warnMsg("analyze a directory first")
		pause()
		return
	}
	f := prompt("format txt/md/json/csv/sarif")
	o := prompt("output file (blank=stdout)")
	if err := emit(lastReport, f, o); err != nil {
		errMsg(err.Error())
	}
	pause()
}
