package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func Run(opts Options) (*Report, error) {
	if opts.Root == "" {
		return nil, errors.New("root is required")
	}
	if opts.MaxSnippets <= 0 {
		opts.MaxSnippets = 15
	}
	if opts.ContextLines < 0 {
		opts.ContextLines = 0
	}

	rep := &Report{
		Root:           opts.Root,
		CountByKind:    map[Kind]int{},
		AvgDeltaByKind: map[Kind]float64{},
	}

	fset := token.NewFileSet()

	funcKeyHasFinding := map[string]bool{}

	var findings []Finding
	var narrow []string

	err := filepath.WalkDir(opts.Root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := filepath.Base(path)
			switch base {
			case ".git", "vendor":
				return fs.SkipDir
			}
			if base == "testdata" {
				return fs.SkipDir
			}
			return nil
		}

		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if shouldSkipGoFileByName(path) {
			return nil
		}

		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if isGeneratedGoFile(src) {
			return nil
		}

		// LOC counts included files only
		rep.FilesIncluded++
		rep.LOC += countLOC(src)

		file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			narrow = append(narrow, fmt.Sprintf("%s: parse error: %v", rel(opts.Root, path), err))
			return nil
		}

		// Function declarations only (func literals are noise for repo-wide TRP)
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			rep.FuncsTotal++

			fnName := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				fnName = "(method) " + fnName
			}

			fctx := funcContext{
				root:     opts.Root,
				fset:     fset,
				path:     path,
				src:      src,
				funcName: fnName,
			}

			finds, notes := findPatternsInFunc(&fctx, fd.Body)
			if len(notes) > 0 {
				narrow = append(narrow, notes...)
			}
			if len(finds) == 0 {
				continue
			}
			funcKey := path + "::" + fnName + fmt.Sprintf("@%d", fset.Position(fd.Pos()).Line)
			if !funcKeyHasFinding[funcKey] {
				funcKeyHasFinding[funcKey] = true
				rep.FuncsWithPattern++
			}
			findings = append(findings, finds...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	rep.Findings = findings
	rep.NarrowCases = narrow

	// Aggregate
	rep.PatternsTotal = len(findings)
	sumDeltaByKind := map[Kind]int{}
	cntDeltaByKind := map[Kind]int{}
	for _, f := range findings {
		rep.CountByKind[f.Kind]++
		rep.EstimatedLOCSaved += max0(f.LOCDelta)
		if f.LOCDelta != 0 {
			sumDeltaByKind[f.Kind] += f.LOCDelta
			cntDeltaByKind[f.Kind]++
			rep.LOCDeltasCollected++
		}
	}
	for _, k := range AllKinds {
		if cntDeltaByKind[k] == 0 {
			rep.AvgDeltaByKind[k] = 0
			continue
		}
		rep.AvgDeltaByKind[k] = float64(sumDeltaByKind[k]) / float64(cntDeltaByKind[k])
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		ai := abs(rep.Findings[i].LOCDelta)
		aj := abs(rep.Findings[j].LOCDelta)
		if ai != aj {
			return ai > aj
		}
		if rep.Findings[i].File != rep.Findings[j].File {
			return rep.Findings[i].File < rep.Findings[j].File
		}
		return rep.Findings[i].StartLine < rep.Findings[j].StartLine
	})
	rep.Snippets = buildSnippets(rep.Findings, opts.MaxSnippets, opts.ContextLines)

	return rep, nil
}

func buildSnippets(findings []Finding, maxSnippets, ctx int) []Snippet {
	var out []Snippet
	seen := map[string]bool{}
	for _, f := range findings {
		if len(out) >= maxSnippets {
			break
		}
		key := fmt.Sprintf("%s:%d:%d:%s", f.File, f.StartLine, f.EndLine, f.Kind)
		if seen[key] {
			continue
		}
		seen[key] = true
		code := readSnippet(f.File, f.StartLine, f.EndLine, ctx)
		if code == "" {
			continue
		}
		out = append(out, Snippet{
			Kind:      f.Kind,
			File:      f.File,
			StartLine: f.StartLine,
			EndLine:   f.EndLine,
			Code:      code,
		})
	}
	return out
}

func readSnippet(path string, startLine, endLine, ctx int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := splitLines(b)
	if startLine < 1 {
		startLine = 1
	}
	if endLine < startLine {
		endLine = startLine
	}
	s := maxInt(1, startLine-ctx)
	e := minInt(len(lines), endLine+ctx)
	var buf bytes.Buffer
	for i := s; i <= e; i++ {
		prefix := "   "
		if i >= startLine && i <= endLine {
			prefix = " > "
		}
		fmt.Fprintf(&buf, "%s%4d|%s\n", prefix, i, lines[i-1])
	}
	return strings.TrimRight(buf.String(), "\n")
}

func splitLines(b []byte) []string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)
	var out []string
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	if len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
	}
	return out
}

func countLOC(src []byte) int {
	if len(src) == 0 {
		return 0
	}
	n := bytes.Count(src, []byte{'\n'})
	if n == 0 {
		return 1
	}
	if src[len(src)-1] == '\n' {
		return n
	}
	return n + 1
}

func shouldSkipGoFileByName(path string) bool {
	base := filepath.Base(path)
	l := strings.ToLower(base)
	if strings.HasSuffix(l, "_test.go") {
		return false
	}
	if strings.Contains(l, "mock") || strings.Contains(l, "mocks") {
		return true
	}
	if strings.Contains(l, "generated") || strings.HasSuffix(l, "_gen.go") || strings.HasSuffix(l, ".gen.go") {
		return true
	}
	if strings.Contains(l, "zz_generated") {
		return true
	}
	return false
}

func isGeneratedGoFile(src []byte) bool {
	limit := 2048
	if len(src) < limit {
		limit = len(src)
	}
	h := strings.ToLower(string(src[:limit]))
	if strings.Contains(h, "code generated") && strings.Contains(h, "do not edit") {
		return true
	}
	return false
}

func rel(root, path string) string {
	if r, err := filepath.Rel(root, path); err == nil {
		return r
	}
	return path
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func max0(x int) int {
	if x < 0 {
		return 0
	}
	return x
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
