package main

import (
	"strings"
)

// ---------------------------------------------------------------------------
// ASCII treemap (squarified layout into a character grid)
// ---------------------------------------------------------------------------

type rect struct {
	x, y, w, h int
	n          *node
}

// squarify lays out children into the given rectangle proportionally to size.
func squarify(children []*node, x, y, w, h int, out *[]rect) {
	if w <= 0 || h <= 0 || len(children) == 0 {
		return
	}
	var total int64
	for _, c := range children {
		total += c.size + 1
	}
	if total == 0 {
		return
	}
	// split along the longer axis recursively (slice-and-dice variant)
	if w >= h {
		cx := x
		for i, c := range children {
			cw := int(float64(w) * float64(c.size+1) / float64(total))
			if i == len(children)-1 {
				cw = x + w - cx
			}
			if cw < 1 {
				cw = 1
			}
			*out = append(*out, rect{cx, y, cw, h, c})
			cx += cw
			if cx >= x+w {
				break
			}
		}
	} else {
		cy := y
		for i, c := range children {
			ch := int(float64(h) * float64(c.size+1) / float64(total))
			if i == len(children)-1 {
				ch = y + h - cy
			}
			if ch < 1 {
				ch = 1
			}
			*out = append(*out, rect{x, cy, w, ch, c})
			cy += ch
			if cy >= y+h {
				break
			}
		}
	}
}

func renderTreemap(root *node, width, height int) string {
	if width < 10 {
		width = 60
	}
	if height < 5 {
		height = 16
	}
	grid := make([][]rune, height)
	labels := make([][]rune, height)
	for i := range grid {
		grid[i] = make([]rune, width)
		labels[i] = make([]rune, width)
		for j := range grid[i] {
			grid[i][j] = ' '
			labels[i][j] = ' '
		}
	}
	children := root.children
	if len(children) > 24 {
		children = children[:24]
	}
	var rects []rect
	squarify(children, 0, 0, width, height, &rects)
	shades := []rune{'\u2591', '\u2592', '\u2593', '\u2588'}
	for idx, r := range rects {
		sh := shades[idx%len(shades)]
		for yy := r.y; yy < r.y+r.h && yy < height; yy++ {
			for xx := r.x; xx < r.x+r.w && xx < width; xx++ {
				grid[yy][xx] = sh
			}
		}
		// place a short label
		lbl := []rune(truncStr(r.n.name, maxI(r.w-1, 1)))
		if r.h >= 1 && r.w >= 2 {
			ly := r.y + r.h/2
			for i, ch := range lbl {
				if r.x+i < width && ly < height {
					labels[ly][r.x+i] = ch
				}
			}
		}
	}
	var b strings.Builder
	for i := 0; i < height; i++ {
		for j := 0; j < width; j++ {
			if labels[i][j] != ' ' {
				b.WriteRune(labels[i][j])
			} else {
				b.WriteRune(grid[i][j])
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}
