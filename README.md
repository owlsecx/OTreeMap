<h1 align="center">🦉 OTreeMap</h1>

<p align="center"><b>Disk Usage Treemap Analyzer</b><br/>
Treemap · Largest items · Extensions · Age · Prune · Snapshots · Growth</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTreeMap/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only directories and systems you own or
> have explicit written permission to review. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OTreeMap is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OTreeMap is a read-only disk usage analyzer written in Go. It walks a directory
tree, adds up the sizes, and shows where the space goes as an ASCII treemap. It
ranks the largest directories and files, breaks usage down by extension, age,
permission and storage category, suggests caches and stale data worth pruning,
and records snapshots so you can see later which directories grew. Reports export
as txt, Markdown, JSON, CSV or SARIF with an A+ to F posture grade. Everything
runs from an interactive menu, or straight from the command line for scripts and
scheduled snapshots. It never deletes or modifies a file.

---

## 💭 Why I built this

Disks fill up quietly. A forgotten `node_modules`, a log nobody rotates, a build
directory from last year — and one day the server stops. I wanted a small tool
that shows at a glance where the bytes went, tells me what is safe to clear, and
can remember how things looked last month — without a GUI, a daemon or a network
connection. That is OTreeMap.

— Khaled.s.Haddad

---

## ✨ Features

- **ASCII treemap** — a squarified, proportional box view of where the space goes
- **Largest directories and files**, ranked, with configurable depth and top-N
- **Extension statistics** — bytes and file counts per extension
- **Age histogram** — file counts and sizes by last-modified age
- **Permissions and owners** — world-writable, setuid / setgid and executable items
- **Storage categories** — media, code, archives, logs, images and more
- **Hot directories** — the directories holding the most files, and empty directories
- **Prune suggestions** — cache / build directories and large stale data
- **Compression estimate** and written storage recommendations
- **Snapshots and growth** — save usage to JSON, compare against it later
- **Drill-down navigator**, size percentiles, same-name files and two-tree comparison
- **Scan controls** — depth limit, size threshold, hidden files, symlink policy
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`, graded A+ to F
- **Interactive menu** with 17 options and an in-app help page
- Standard library only — no third-party modules, a single static binary
- **HTML report** — one self-contained page, the ending of `--output` decides the format
- **Honest estimate** — only file types that are known to pack well count for the compression hint

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OTreeMap` from the
[v2.0.0 release](https://github.com/owlsecx/OTreeMap/releases/tag/v2.0.0):

```bash
chmod +x OTreeMap
./OTreeMap
```

**From source:**

```bash
git clone https://github.com/owlsecx/OTreeMap.git
cd OTreeMap
go build -o OTreeMap .
./OTreeMap
# or install it into your Go bin directory:
go install github.com/owlsecx/OTreeMap@latest
```

---

## 🚀 Usage

Launch `OTreeMap` with no arguments for the interactive menu, or drive it from
the command line:

```bash
# treemap and the 20 largest items under /var
OTreeMap --path /var --top 20 --treemap

# extension breakdown and prune suggestions as a Markdown report
OTreeMap --path ~/projects --ext-stats --prune --format md --output du.md

# largest directories, three levels deep
OTreeMap --path /home --dirs --max-depth 3

# record a snapshot, then compare against it later
OTreeMap --path /var --snapshot base.json
OTreeMap --path /var --baseline base.json

# JSON report for scripts and CI
OTreeMap --path /data --age --perms --categories --format json

OTreeMap --path /var --output du.html        # page with all numbers
```

Run `OTreeMap --help` for every flag.

---

## 🗂️ Project layout

```
main.go          command-line entry point & flag handling
ui.go            terminal colours, banner, prompts, tables and menu
help.go          in-app help pages
report.go        finding model, A+..F grading and txt/md/json/csv/sarif export
util.go          hex dump, entropy, formatting and text helpers
mitre.go         MITRE ATT&CK and CWE reference tables
tree.go          directory walker and size aggregation
stats.go         extension statistics and depth profile
treemap.go       squarified ASCII treemap
prune.go         prune suggestions
snapshot.go      snapshot save / load and growth diff
treereport.go    report builder for a scanned tree
insights.go      age, permission, owner, hot-directory, compression and category views
drill.go         interactive drill-down navigator and related screens
percentiles.go   size percentiles, same-name files and best practices
depth.go         directory depth statistics
outline.go       outline view, tree comparison and quota context
tui.go           interactive menu and main screens
selftest.go      demo tree and built-in self-tests
html.go, htmlreport.go   HTML report
```

---

## 🔍 Transparency

OTreeMap is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network and uses only the Go standard library. It only
reads file metadata under the path you give it, and writes a report or snapshot
only when you ask for one (the demo and self-test build a temporary tree and
remove it afterwards). Verify it yourself — read `tree.go` and `snapshot.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTreeMap/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
