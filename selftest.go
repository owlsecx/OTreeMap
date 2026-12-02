package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// ---------------------------------------------------------------------------
// Demo + self-test
// ---------------------------------------------------------------------------

func runDemo(format, output string) {
	banner()
	info("creating a synthetic directory tree in a temp dir")
	dir, err := os.MkdirTemp("", "otreemap-demo-")
	if err != nil {
		errMsg(err.Error())
		return
	}
	defer os.RemoveAll(dir)
	layout := map[string]int{
		"media/video/clip1.mp4":                  9_000_000,
		"media/video/clip2.mp4":                  7_500_000,
		"media/photos/img1.jpg":                  1_200_000,
		"media/photos/img2.jpg":                  1_100_000,
		"projects/app/node_modules/dep/index.js": 3_000_000,
		"projects/app/src/main.go":               40_000,
		"logs/app.log":                           180_000_000,
		"cache/.cache/blob":                      5_000_000,
		"docs/report.pdf":                        800_000,
	}
	for rel, sz := range layout {
		full := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(full), 0755)
		os.WriteFile(full, make([]byte, sz), 0644)
	}
	// many tiny files
	tinyDir := filepath.Join(dir, "projects/app/node_modules/dep/.cache")
	os.MkdirAll(tinyDir, 0755)
	for i := 0; i < 1200; i++ {
		os.WriteFile(filepath.Join(tinyDir, "t"+strconv.Itoa(i)), []byte("x"), 0644)
	}
	cfg := defaultDU(dir)
	root, warns, _ := buildTree(cfg)
	fmt.Println()
	okMsg("total: " + humanBytes(root.size) + "  files: " + commaInt(root.count))
	fmt.Println()
	fmt.Println("  " + col("ASCII treemap", R+B))
	fmt.Print(renderTreemap(root, 66, 14))
	fmt.Println()
	fmt.Println("  " + col("largest directories", R+B))
	table([]string{"SIZE", "SHARE", "PATH"}, largestRows(root, true, false, 6))
	fmt.Println()
	rep := buildReport(root, cfg, warns)
	rep.Notes = append(rep.Notes, "Demo tree is synthetic and removed on exit.")
	showFindingsTUI(rep)
	fmt.Println()
	if output != "" || format != "txt" {
		if err := emit(rep, format, output); err != nil {
			errMsg(err.Error())
			return
		}
	}
	okMsg("demo complete")
}

func runSelfTest() {
	banner()
	info("running internal self-tests")
	fmt.Println()
	pass, fail := 0, 0
	check := func(n string, c bool) {
		if c {
			pass++
			okMsg(n)
		} else {
			fail++
			errMsg(n)
		}
	}
	dir, _ := os.MkdirTemp("", "otm-st-")
	defer os.RemoveAll(dir)
	os.MkdirAll(filepath.Join(dir, "a/b"), 0755)
	os.WriteFile(filepath.Join(dir, "a/f1"), make([]byte, 1000), 0644)
	os.WriteFile(filepath.Join(dir, "a/b/f2"), make([]byte, 2000), 0644)
	os.WriteFile(filepath.Join(dir, "top"), make([]byte, 5000), 0644)
	root, _, _ := buildTree(defaultDU(dir))
	check("aggregate total 8000", root.size == 8000)
	check("file count 3", root.count == 3)
	check("dir count >=2", root.dirs >= 2)
	check("max depth 2", maxDepth(root) == 2)
	a := findNode(root, filepath.Join(dir, "a"))
	check("subdir aggregate 3000", a != nil && a.size == 3000)
	check("largest file is top", largestNodes(root, false, true, 1)[0].name == "top")
	es := extensionStats(root)
	check("ext stats non-empty", len(es) >= 1)
	check("parseSizeTM 1M", parseSizeTM("1M") == 1<<20)
	check("isCacheLike node_modules", isCacheLike("node_modules"))
	tm := renderTreemap(root, 40, 8)
	check("treemap renders", len(tm) > 40)
	snap := makeSnapshot(root)
	check("snapshot has entries", len(snap.Entries) >= 2)
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("%d passed, %d failed", pass, fail))
		os.Exit(1)
	}
}
