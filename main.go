// OTreeMap — Disk Usage Treemap Analyzer
// Part of the OWL security suite.  Author: khaled.s.haddad   Site: owlsec.org
// Language: Go (stdlib only, CGO disabled, static single-file build).
//
// OTreeMap is a professional, offline-first Disk Usage Treemap Analyzer with an interactive red/black
// TUI and a full CLI (flag-based) supporting txt|md|json|csv|sarif exports, MITRE
// ATT&CK tagging on findings where meaningful, and A+..F posture grading.

package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	APPNAME = "OTreeMap"
	TAGLINE = "Disk Usage Treemap Analyzer"
	VERSION = "2.0.0"
)

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

func usage() {
	banner()
	w := os.Stdout
	fmt.Fprintln(w, col("  USAGE", R+B)+"  "+APPNAME+" [flags]")
	fmt.Fprintln(w, col("  No flags → interactive TUI.  Flags → one-shot CLI. Read-only.", GY))
	fmt.Fprintln(w)
	printHelpSection("SCAN", []string{
		"--path DIR         directory to analyze (required for CLI)",
		"--max-depth N      limit recursion depth (default 64)",
		"--min-size SIZE    ignore items smaller than SIZE for suggestions",
		"--hidden           include dotfiles/dotdirs",
		"--follow-symlinks  follow symbolic links",
	})
	printHelpSection("VIEWS", []string{
		"--top N            show top-N largest items (default 15)",
		"--dirs             rank largest directories",
		"--files            rank largest files",
		"--ext-stats        extension size breakdown",
		"--treemap          render an ASCII treemap",
		"--tm-width N       treemap width (default 70)",
		"--tm-height N      treemap height (default 18)",
		"--prune            list prune/reclaim suggestions",
		"--age              file age histogram",
		"--perms            permission/ownership summary",
		"--categories       storage category breakdown",
		"--hot              directories with most files",
		"--compress         compression-potential estimate",
		"--recommend        storage recommendations",
	})
	printHelpSection("GROWTH", []string{
		"--snapshot FILE    save a directory-size snapshot and exit",
		"--baseline FILE    compare current tree to a saved snapshot",
	})
	printHelpSection("REPORTING", []string{
		"--format FMT       txt|md|json|csv|sarif|html (default: by the ending of --output)",
		"--output FILE      write report to FILE",
		"--no-color         disable ANSI colour",
	})
	printHelpSection("GENERAL", []string{
		"--demo             synthetic demo tree",
		"--selftest         internal tests",
		"--version          print version",
		"-h, --help         this help",
	})
	printHelpSection("EXAMPLES", []string{
		APPNAME + " --path / --top 20 --treemap",
		APPNAME + " --path ~/projects --prune --format md --output du.md",
		APPNAME + " --path /var --snapshot base.json",
	})
	line(64)
}

func printVersion() {
	fmt.Printf("%s %s  (OWL suite — khaled.s.haddad / owlsec.org)\n", APPNAME, VERSION)
}

var lastRoot *node
var lastCfg duConfig
var lastReport *Report

func main() {
	var (
		path      string
		maxDepthF int
		minSize   string
		top       int
		dirsF     bool
		filesF    bool
		extF      bool
		treemapF  bool
		tmW       int
		tmH       int
		pruneF    bool
		snapF     string
		baseF     string
		hidden    bool
		follow    bool
		format    string
		output    string
		nocolor   bool
		demo      bool
		selftest  bool
		showVer   bool
	)
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = usage
	fs.StringVar(&path, "path", "", "")
	fs.StringVar(&path, "target", "", "")
	fs.IntVar(&maxDepthF, "max-depth", 64, "")
	fs.StringVar(&minSize, "min-size", "0", "")
	fs.IntVar(&top, "top", 15, "")
	fs.BoolVar(&dirsF, "dirs", false, "")
	fs.BoolVar(&filesF, "files", false, "")
	fs.BoolVar(&extF, "ext-stats", false, "")
	fs.BoolVar(&treemapF, "treemap", false, "")
	fs.IntVar(&tmW, "tm-width", 70, "")
	fs.IntVar(&tmH, "tm-height", 18, "")
	fs.BoolVar(&pruneF, "prune", false, "")
	fs.StringVar(&snapF, "snapshot", "", "")
	fs.StringVar(&baseF, "baseline", "", "")
	fs.BoolVar(&hidden, "hidden", false, "")
	fs.BoolVar(&follow, "follow-symlinks", false, "")
	fs.StringVar(&format, "format", "", "")
	fs.StringVar(&output, "output", "", "")
	fs.BoolVar(&nocolor, "no-color", false, "")
	fs.BoolVar(&demo, "demo", false, "")
	fs.BoolVar(&selftest, "selftest", false, "")
	fs.BoolVar(&showVer, "version", false, "")
	ageF := fs.Bool("age", false, "")
	permsF := fs.Bool("perms", false, "")
	catsF := fs.Bool("categories", false, "")
	hotF := fs.Bool("hot", false, "")
	recF := fs.Bool("recommend", false, "")
	compF := fs.Bool("compress", false, "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return
		}
		errMsg(err.Error())
		os.Exit(2)
	}
	if nocolor {
		noColor = true
	}
	if f, err := chooseFormat(format, output); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		format = f
	}
	switch {
	case showVer:
		printVersion()
		return
	case selftest:
		runSelfTest()
		return
	case demo:
		runDemo(format, output)
		return
	case path != "":
		cfg := defaultDU(path)
		cfg.maxDepth = maxDepthF
		cfg.minSize = parseSizeTM(minSize)
		cfg.includeHid = hidden
		cfg.followLink = follow
		root, warns, err := buildTree(cfg)
		if err != nil && root.size == 0 {
			errMsg(err.Error())
			os.Exit(1)
		}
		if snapF != "" {
			if err := saveSnapshot(makeSnapshot(root), snapF); err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			okMsg("saved snapshot to " + snapF)
			return
		}
		if root.size == 0 {
			errMsg("nothing to measure: no readable file with content under " + path)
			os.Exit(1)
		}
		rep := buildReport(root, cfg, warns)
		if baseF != "" {
			old, err := loadSnapshot(baseF)
			if err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			rows := growthDiff(old, root)
			rep.Stats = append(rep.Stats, KV{"growth_since", old.Created}, KV{"total_delta", humanBytes(root.size - old.Total)})
			for i, g := range rows {
				if i >= 20 {
					break
				}
				sign := "+"
				if g.delta < 0 {
					sign = "-"
				}
				rep.Stats = append(rep.Stats, KV{"Δ " + truncStr(g.path, 40), sign + humanBytes(absI64(g.delta))})
			}
		}
		if extF {
			for i, e := range extensionStats(root) {
				if i >= 10 {
					break
				}
				rep.Stats = append(rep.Stats, KV{"ext:" + e.ext, fmt.Sprintf("%s (%s files)", humanBytes(e.bytes), commaInt(e.count))})
			}
		}
		if dirsF {
			for _, x := range largestNodes(root, true, false, top) {
				rep.Stats = append(rep.Stats, KV{"dir:" + truncStr(x.path, 40), humanBytes(x.size)})
			}
		}
		if filesF {
			for _, x := range largestNodes(root, false, true, top) {
				rep.Stats = append(rep.Stats, KV{"file:" + truncStr(x.path, 40), humanBytes(x.size)})
			}
		}
		if pruneF {
			pruneMin := cfg.minSize
			if pruneMin <= 0 {
				pruneMin = 1024 * 1024
			}
			for i, p := range pruneSuggestions(root, pruneMin) {
				if i >= 20 {
					break
				}
				rep.Notes = append(rep.Notes, fmt.Sprintf("prune %s (%s): %s", p.path, humanBytes(p.size), p.reason))
			}
		}
		if *ageF {
			rep.Stats = append(rep.Stats, ageHistogram(root)...)
		}
		if *permsF {
			p := permissionSummary(root)
			rep.Stats = append(rep.Stats, KV{"world_writable", commaInt(p.worldWritable)}, KV{"setuid", commaInt(p.setuid)}, KV{"setgid", commaInt(p.setgid)}, KV{"executables", commaInt(p.executable)})
		}
		if *catsF {
			for _, c := range categorize(root) {
				rep.Stats = append(rep.Stats, KV{"cat:" + c.K, c.V})
			}
		}
		if *hotF {
			for _, hd := range hotDirectories(root, 15) {
				rep.Stats = append(rep.Stats, KV{"hot:" + truncStr(hd.path, 40), strconv.Itoa(directFileCount(hd)) + " files"})
			}
		}
		if *compF {
			orig, est := compressionEstimate(root)
			rep.Stats = append(rep.Stats, KV{"compress_estimate", fmt.Sprintf("%s -> %s", humanBytes(orig), humanBytes(est))})
		}
		if *recF {
			for _, rc := range recommendations(root, cfg) {
				rep.Notes = append(rep.Notes, "advice: "+rc)
			}
		}
		if treemapF && format == "txt" && output == "" {
			banner()
			fmt.Print(renderTreemap(root, tmW, tmH))
			fmt.Println()
		}
		if err := emit(rep, format, output); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		return
	default:
		interactive()
	}
}

func parseSizeTM(s string) int64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0" {
		return 0
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "G"), strings.HasSuffix(s, "GB"):
		mult = 1 << 30
		s = strings.TrimRight(s, "GB")
	case strings.HasSuffix(s, "M"), strings.HasSuffix(s, "MB"):
		mult = 1 << 20
		s = strings.TrimRight(s, "MB")
	case strings.HasSuffix(s, "K"), strings.HasSuffix(s, "KB"):
		mult = 1 << 10
		s = strings.TrimRight(s, "KB")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return int64(v * float64(mult))
}
