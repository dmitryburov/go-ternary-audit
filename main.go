package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ternary-audit/pkg/audit"
)

func main() {
	var (
		root         string
		jsonOut      bool
		maxSnippets  int
		contextLines int
	)

	flag.StringVar(&root, "root", "", "root directory to analyze (defaults to current working directory)")
	flag.BoolVar(&jsonOut, "json", false, "emit JSON report to stdout")
	flag.IntVar(&maxSnippets, "snippets", 15, "max number of code snippets to include in the report")
	flag.IntVar(&contextLines, "context", 2, "context lines around each finding in snippets")
	flag.Parse()

	if root == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(os.Stderr, "getwd:", err)
			os.Exit(2)
		}
		root = cwd
	}
	root, _ = filepath.Abs(root)

	report, err := audit.Run(audit.Options{
		Root:         root,
		MaxSnippets:  maxSnippets,
		ContextLines: contextLines,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	// Stable output.
	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.Kind < b.Kind
	})

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}

	fmt.Println("Ternary Replacement Potential audit")
	fmt.Println()
	fmt.Printf("Root: %s\n", report.Root)
	fmt.Printf("Go files included: %d\n", report.FilesIncluded)
	fmt.Printf("LOC (included): %d\n", report.LOC)
	fmt.Println()

	fmt.Println("| Total funcs | Funcs with pattern | TRP | Total patterns | TKLOC | LOC delta (avg) |")
	fmt.Println("| ------------- | ------------------- | --- | --------------- | ----- | ------------------- |")
	fmt.Printf("| %d | %d | %.2f%% | %d | %.3f | %.2f |\n",
		report.FuncsTotal,
		report.FuncsWithPattern,
		report.TRPPercent(),
		report.PatternsTotal,
		report.TPKL(),
		report.AvgLOCDelta(),
	)
	fmt.Println()

	fmt.Printf("Estimated line savings (sum over findings): %d LOC\n", report.EstimatedLOCSaved)
	fmt.Println()

	fmt.Println("Breakdown by kind:")
	for _, k := range audit.AllKinds {
		c := report.CountByKind[k]
		if c == 0 {
			continue
		}
		fmt.Printf("- %s: %d (avg LOC delta %.2f)\n", k, c, report.AvgDeltaByKind[k])
	}
	fmt.Println()

	if len(report.NarrowCases) > 0 {
		fmt.Println("Narrow / ambiguous cases (may require manual review):")
		for _, s := range report.NarrowCases {
			fmt.Printf("- %s\n", s)
		}
		fmt.Println()
	}

	if len(report.Snippets) > 0 {
		fmt.Println("Examples worth a closer look:")
		for _, sn := range report.Snippets {
			loc := fmt.Sprintf("%s:%d", sn.File, sn.StartLine)
			if sn.EndLine > sn.StartLine {
				loc = fmt.Sprintf("%s:%d-%d", sn.File, sn.StartLine, sn.EndLine)
			}
			fmt.Printf("\n[%s] %s\n", sn.Kind, strings.TrimPrefix(loc, report.Root+string(os.PathSeparator)))
			fmt.Println(sn.Code)
		}
	}
}
