package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ============================================================================
//  OTreeMap domain engine — recursive disk-usage analyzer with an ASCII
//  treemap, largest-item ranking, extension statistics, depth profiling,
//  prune suggestions, and snapshot-based growth tracking. Read-only.
// ============================================================================

type node struct {
	name     string
	path     string
	isDir    bool
	size     int64 // own size (files) or aggregate (dirs)
	self     int64 // bytes directly in this dir (non-recursive files)
	count    int64 // number of files in subtree
	dirs     int64 // number of directories in subtree
	depth    int
	mode     os.FileMode
	modTime  time.Time
	children []*node
}

type duConfig struct {
	root       string
	maxDepth   int
	minSize    int64
	followLink bool
	includeHid bool
	oneFS      bool
	apparent   bool
}

func defaultDU(root string) duConfig { return duConfig{root: root, maxDepth: 64} }

// buildTree walks the filesystem and constructs an aggregated size tree.
func buildTree(cfg duConfig) (*node, []string, error) {
	var warns []string
	root := &node{name: filepath.Base(cfg.root), path: cfg.root, isDir: true, depth: 0}
	nodes := map[string]*node{cfg.root: root}
	walkFn := func(p string, d os.DirEntry, err error) error {
		if err != nil {
			warns = append(warns, "access: "+p+": "+err.Error())
			if p == cfg.root {
				return err
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == cfg.root {
			info, _ := d.Info()
			if info != nil {
				root.modTime = info.ModTime()
				root.mode = info.Mode()
			}
			return nil
		}
		name := d.Name()
		if !cfg.includeHid && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(cfg.root, p)
		depth := strings.Count(rel, string(os.PathSeparator)) + 1
		if cfg.maxDepth > 0 && depth > cfg.maxDepth && d.IsDir() {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			warns = append(warns, "stat: "+p+": "+err.Error())
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 && !cfg.followLink {
			return nil
		}
		parent := nodes[filepath.Dir(p)]
		if parent == nil {
			parent = root
		}
		n := &node{name: name, path: p, isDir: d.IsDir(), depth: depth, mode: info.Mode(), modTime: info.ModTime()}
		if d.IsDir() {
			nodes[p] = n
		} else {
			n.size = info.Size()
			n.count = 1
		}
		parent.children = append(parent.children, n)
		return nil
	}
	err := filepath.WalkDir(cfg.root, walkFn)
	aggregate(root)
	return root, warns, err
}

// aggregate computes subtree sizes/counts bottom-up.
func aggregate(n *node) {
	if !n.isDir {
		n.count = 1
		return
	}
	var total, selfBytes, count, dirs int64
	for _, c := range n.children {
		aggregate(c)
		total += c.size
		count += c.count
		if c.isDir {
			dirs += c.dirs + 1
		} else {
			selfBytes += c.size
		}
	}
	n.size = total
	n.self = selfBytes
	n.count = count
	n.dirs = dirs
	sort.Slice(n.children, func(i, j int) bool { return n.children[i].size > n.children[j].size })
}

// flatten returns all nodes (optionally only dirs or only files).
func flatten(n *node, dirsOnly, filesOnly bool) []*node {
	var out []*node
	var rec func(*node)
	rec = func(x *node) {
		if x.isDir && !filesOnly {
			out = append(out, x)
		}
		if !x.isDir && !dirsOnly {
			out = append(out, x)
		}
		for _, c := range x.children {
			rec(c)
		}
	}
	rec(n)
	return out
}

func largestNodes(root *node, dirsOnly, filesOnly bool, n int) []*node {
	all := flatten(root, dirsOnly, filesOnly)
	sort.Slice(all, func(i, j int) bool { return all[i].size > all[j].size })
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// findNode locates a node by path.
func findNode(root *node, path string) *node {
	if root.path == path {
		return root
	}
	for _, c := range root.children {
		if n := findNode(c, path); n != nil {
			return n
		}
	}
	return nil
}
