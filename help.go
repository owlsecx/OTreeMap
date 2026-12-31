package main

import (
	"fmt"
	"strings"
)

// ---- OWL house help (shared layout) ----
type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := []string{}
	cur := ""
	for _, w := range words {
		if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
			out = append(out, cur)
			cur = w
		} else if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	out = append(out, cur)
	return out
}
func owlHelpTitle(t string) { fmt.Println(); fmt.Println("  " + col("▸ "+t, B+CY)) }
func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}
func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}
func tuiHelp() {
	clear()
	banner()
	rule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	rule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	rule()
	fmt.Println("  " + col("Next page: command-line flags & examples", DIM))
	pause()
	clear()
	usage()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

// ---- OWL house help content ----
var owlHelpAbout = []string{
	"OTreeMap analyses disk usage under a directory and renders it as an ASCII treemap. It walks the tree, aggregates sizes, and surfaces the largest directories and files, extension and age breakdowns, permission/owner summaries, storage categories and prune suggestions.",
	"It can snapshot usage to JSON and later show growth versus that snapshot, and export any report as txt / md / json / csv / sarif. Everything is read-only; it never deletes or modifies files.",
}
var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Most options ask for a path (default: current directory) and a count. Start with [1] Analyze to build the tree, then explore with the treemap, largest-dirs/files and the drill-down navigator. [H] opens this help, [0] or q quits.",
	"Everything is also available from the command line (see page 2) for scripting and scheduled snapshots.",
}
var owlHelpMenu = []owlHelpItem{
	{"1", "Analyze a directory: walk a path and show totals, file/dir counts and depth."},
	{"2", "ASCII treemap: proportional box view of where the space goes."},
	{"3/4", "Largest directories / files: the top space consumers, ranked."},
	{"5", "Extension statistics: bytes and counts grouped by file extension."},
	{"6", "Depth profile: how size is distributed across directory depth."},
	{"7", "Prune suggestions: caches, build dirs and large stale files worth clearing."},
	{"8/9", "Save snapshot / Growth vs snapshot: record usage to JSON, then diff later to see what grew."},
	{"10", "Export last report: write the latest result as txt/md/json/csv/sarif."},
	{"11", "Drill-down navigator: walk into subdirectories interactively."},
	{"12", "Age histogram: file counts/size by last-modified age."},
	{"13", "Permissions & owners: summarise modes and owners under the tree."},
	{"14", "Storage categories: group by kind (media, code, archives, …)."},
	{"15", "Hot directories: the directories holding the most files, plus a count of empty directories."},
	{"16", "Recommendations: graded findings summarising cleanup opportunities."},
	{"17", "Self-test: build a temp tree and verify the aggregation engine."},
}
var owlHelpTips = []owlHelpItem{
	{"*", "All analysis is read-only. Prune suggestions only list candidates — OTreeMap never deletes anything."},
	{"*", "Use [8] to snapshot a path, then [9] weeks later to see exactly which directories grew."},
	{"*", "Symlinks are not followed, so the totals match real on-disk usage without double-counting."},
	{"*", "Run --selftest (or option [17]) to confirm the tree-aggregation engine on a known layout."},
}
