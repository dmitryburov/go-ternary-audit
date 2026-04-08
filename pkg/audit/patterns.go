package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strings"
)

type funcContext struct {
	root     string
	fset     *token.FileSet
	path     string
	src      []byte
	funcName string
}

type condVarInfo struct {
	delta       int
	earliestPos token.Pos
}

func findPatternsInFunc(ctx *funcContext, body *ast.BlockStmt) ([]Finding, []string) {
	var out []Finding
	var notes []string

	condVars := map[string]condVarInfo{}

	scanStmtList := func(stmts []ast.Stmt) {
		for i := 0; i < len(stmts); i++ {
			// 2. conditional return: if-return + return, or if/else both return
			if f, ok := detectConditionalReturn(ctx, stmts, i); ok {
				out = append(out, f)
				continue
			}

			// 1. conditional assignment: var assigned in if/else or default+override
			if f, ok, varName, n := detectConditionalAssignment(ctx, stmts, i); ok {
				if varName != "" {
					f.Vars = []string{varName}
					if old, exists := condVars[varName]; !exists {
						condVars[varName] = condVarInfo{delta: f.LOCDelta, earliestPos: stmts[i].Pos()}
					} else if stmts[i].Pos() < old.earliestPos {
						old.earliestPos = stmts[i].Pos()
						condVars[varName] = old
					}
				}
				out = append(out, f)
				if n != "" {
					notes = append(notes, n)
				}
				continue
			}

			// 4. inline expression: var decl (zero) + if assign + use
			if f, ok, varName := detectInlineExpression(ctx, stmts, i); ok {
				if varName != "" {
					f.Vars = []string{varName}
				}
				out = append(out, f)
				continue
			}
		}
	}

	ast.Inspect(body, func(n ast.Node) bool {
		b, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		scanStmtList(b.List)
		return true
	})

	// Pattern 3 is more global: try to spot "vars computed then used in a composite literal"
	f3 := detectBloatedConstructor(ctx, body, condVars)
	out = append(out, f3...)

	return out, notes
}

func detectConditionalReturn(ctx *funcContext, stmts []ast.Stmt, i int) (Finding, bool) {
	ifs, ok := stmts[i].(*ast.IfStmt)
	if !ok {
		return Finding{}, false
	}

	// Case A: if { return ... } else { return ... }
	if ifs.Else != nil {
		tb := asBlock(ifs.Body)
		eb := elseBlock(ifs.Else)
		if tb != nil && eb != nil && len(tb.List) == 1 && len(eb.List) == 1 {
			_, ok1 := tb.List[0].(*ast.ReturnStmt)
			_, ok2 := eb.List[0].(*ast.ReturnStmt)
			if ok1 && ok2 {
				return findingFromNodes(ctx, KindConditionalReturn, ctx.funcName, ifs, ifs, "if/else оба return"), true
			}
		}
	}

	// Case B: if { return ... } ; return ...
	if ifs.Else == nil && i+1 < len(stmts) {
		tb := asBlock(ifs.Body)
		if tb != nil && len(tb.List) == 1 {
			if _, ok := tb.List[0].(*ast.ReturnStmt); ok {
				if _, ok2 := stmts[i+1].(*ast.ReturnStmt); ok2 {
					f := findingFromSpan(ctx, KindConditionalReturn, ctx.funcName, ifs.Pos(), stmts[i+1].End(), "if-return + return")
					return f, true
				}
			}
		}
	}

	return Finding{}, false
}

func detectConditionalAssignment(ctx *funcContext, stmts []ast.Stmt, i int) (Finding, bool, string, string) {
	ifs, ok := stmts[i].(*ast.IfStmt)
	if !ok || ifs.Cond == nil {
		return Finding{}, false, "", ""
	}

	// Case A: if { x = a } else { x = b } (single assignment each)
	if ifs.Else != nil {
		tb := asBlock(ifs.Body)
		eb := elseBlock(ifs.Else)
		if tb != nil && eb != nil && len(tb.List) == 1 && len(eb.List) == 1 {
			as1, ok1 := tb.List[0].(*ast.AssignStmt)
			as2, ok2 := eb.List[0].(*ast.AssignStmt)
			if ok1 && ok2 && as1.Tok == token.ASSIGN && as2.Tok == token.ASSIGN && len(as1.Lhs) == 1 && len(as2.Lhs) == 1 {
				if sameIdent(as1.Lhs[0], as2.Lhs[0]) {
					id := as1.Lhs[0].(*ast.Ident)
					return findingFromNodes(ctx, KindConditionalAssign, ctx.funcName, ifs, ifs, "if/else присваивают одну переменную"), true, id.Name, ""
				}
			}
		}
	}

	// Case B: default+override:
	//   x := <expr>
	//   if cond { x = <expr> }
	// We detect only when the immediately previous stmt is a short var/assign to same ident
	if ifs.Else == nil && i-1 >= 0 {
		prev := stmts[i-1]
		asPrev, ok := prev.(*ast.AssignStmt)
		if ok && (asPrev.Tok == token.DEFINE || asPrev.Tok == token.ASSIGN) && len(asPrev.Lhs) == 1 {
			tb := asBlock(ifs.Body)
			if tb != nil && len(tb.List) == 1 {
				as1, ok1 := tb.List[0].(*ast.AssignStmt)
				if ok1 && as1.Tok == token.ASSIGN && len(as1.Lhs) == 1 && sameIdent(asPrev.Lhs[0], as1.Lhs[0]) {
					f := findingFromSpan(ctx, KindConditionalAssign, ctx.funcName, asPrev.Pos(), ifs.End(), "default+override: init + if assigns same var")
					id := as1.Lhs[0].(*ast.Ident)
					return f, true, id.Name, ""
				}
			}
		}
	}

	// Narrow case: multi-statement branches where first/last stmt is assignment
	// We don't count these as patterns (too lossy) but note them if they match shape
	tb := asBlock(ifs.Body)
	if tb != nil && ifs.Else != nil {
		eb := elseBlock(ifs.Else)
		if eb != nil && len(tb.List) > 1 && len(eb.List) > 1 {
			a1 := lastAssignToIdent(tb.List)
			a2 := lastAssignToIdent(eb.List)
			if a1 != "" && a1 == a2 {
				n := fmt.Sprintf("%s:%d: possible conditional assignment to %q but branches contain multiple statements (skipped)",
					rel(ctx.root, ctx.path), ctx.fset.Position(ifs.Pos()).Line, a1)
				return Finding{}, false, "", n
			}
		}
	}

	return Finding{}, false, "", ""
}

func detectInlineExpression(ctx *funcContext, stmts []ast.Stmt, i int) (Finding, bool, string) {
	// Recognize:
	//   var x T
	//   if cond { x = v }
	//   <use x>
	// and a variant with `x := ""` and if assigns non-empty
	if i+1 >= len(stmts) {
		return Finding{}, false, ""
	}

	name, declPos, ok := varDeclSingleIdent(stmts[i])
	if !ok {
		// Allow `x := ""` or `x := 0` as explicit default.
		name2, pos2, ok2 := shortInitIdent(stmts[i])
		if !ok2 {
			return Finding{}, false, ""
		}
		name, declPos = name2, pos2
	}

	ifs, ok := stmts[i+1].(*ast.IfStmt)
	if !ok || ifs.Else != nil {
		return Finding{}, false, ""
	}
	tb := asBlock(ifs.Body)
	if tb == nil || len(tb.List) != 1 {
		return Finding{}, false, ""
	}
	as1, ok := tb.List[0].(*ast.AssignStmt)
	if !ok || as1.Tok != token.ASSIGN || len(as1.Lhs) != 1 {
		return Finding{}, false, ""
	}
	if !isIdentNamed(as1.Lhs[0], name) {
		return Finding{}, false, ""
	}

	useIdx := -1
	for j := i + 2; j < len(stmts) && j <= i+6; j++ {
		if stmtMentionsIdent(stmts[j], name) {
			if stmtContainsFuncLit(stmts[j]) {
				return Finding{}, false, ""
			}
			useIdx = j
			break
		}
	}
	if useIdx == -1 {
		return Finding{}, false, ""
	}

	f := findingFromSpan(ctx, KindInlineExpression, ctx.funcName, declPos, stmts[useIdx].End(),
		"var/init + if(assign) + use; candidate for inline expr (ternary)")
	return f, true, name
}

func stmtContainsFuncLit(s ast.Stmt) bool {
	found := false
	ast.Inspect(s, func(n ast.Node) bool {
		if found {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

func detectBloatedConstructor(ctx *funcContext, body *ast.BlockStmt, condVars map[string]condVarInfo) []Finding {
	if len(condVars) == 0 {
		return nil
	}

	var findings []Finding
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			vars := condVarsUsedInNode(x, condVars)
			if len(vars) >= 2 {
				f := findingFromNodes(ctx, KindBloatedConstructor, ctx.funcName, x, x,
					fmt.Sprintf("constructor uses %d vars computed via conditional assignment", len(vars)))
				f.Vars = vars
				f.LOCDelta = estimateCtorDeltaFromVars(vars, condVars)
				findings = append(findings, f)
			}
		case *ast.CallExpr:
			vars := condVarsUsedInNode(x, condVars)
			if len(vars) >= 2 {
				f := findingFromNodes(ctx, KindBloatedConstructor, ctx.funcName, x, x,
					fmt.Sprintf("call uses %d vars computed via conditional assignment", len(vars)))
				f.Vars = vars
				f.LOCDelta = estimateCtorDeltaFromVars(vars, condVars)
				findings = append(findings, f)
			}
		}
		return true
	})
	return findings
}

func condVarsUsedInNode(n ast.Node, condVars map[string]condVarInfo) []string {
	seen := map[string]bool{}
	ast.Inspect(n, func(nn ast.Node) bool {
		id, ok := nn.(*ast.Ident)
		if !ok {
			return true
		}
		if _, ok := condVars[id.Name]; ok {
			seen[id.Name] = true
		}
		return true
	})
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func estimateCtorDeltaFromVars(vars []string, condVars map[string]condVarInfo) int {
	sum := 0
	for _, v := range vars {
		if info, ok := condVars[v]; ok {
			sum += max0(info.delta)
		}
	}
	return sum
}

func findingFromNodes(ctx *funcContext, kind Kind, fn string, start, end ast.Node, notes string) Finding {
	return findingFromSpan(ctx, kind, fn, start.Pos(), end.End(), notes)
}

func findingFromSpan(ctx *funcContext, kind Kind, fn string, start, end token.Pos, notes string) Finding {
	s := ctx.fset.Position(start).Line
	e := ctx.fset.Position(end).Line
	locDelta := (e - s + 1) - 1
	if locDelta < 0 {
		locDelta = 0
	}
	return Finding{
		Kind:      kind,
		File:      ctx.path,
		FuncName:  fn,
		StartLine: s,
		EndLine:   e,
		LOCDelta:  locDelta,
		Notes:     notes,
	}
}

func asBlock(b *ast.BlockStmt) *ast.BlockStmt { return b }

func elseBlock(e ast.Stmt) *ast.BlockStmt {
	switch x := e.(type) {
	case *ast.BlockStmt:
		return x
	case *ast.IfStmt:
		return nil
	default:
		return nil
	}
}

func sameIdent(a, b ast.Expr) bool {
	ia, ok1 := a.(*ast.Ident)
	ib, ok2 := b.(*ast.Ident)
	return ok1 && ok2 && ia.Name == ib.Name && ia.Name != "_"
}

func isIdentNamed(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name && name != "_"
}

func lastAssignToIdent(stmts []ast.Stmt) string {
	for i := len(stmts) - 1; i >= 0; i-- {
		as, ok := stmts[i].(*ast.AssignStmt)
		if !ok || as.Tok != token.ASSIGN || len(as.Lhs) != 1 {
			continue
		}
		if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
			return id.Name
		}
	}
	return ""
}

func varDeclSingleIdent(s ast.Stmt) (name string, pos token.Pos, ok bool) {
	ds, ok := s.(*ast.DeclStmt)
	if !ok {
		return "", token.NoPos, false
	}
	gd, ok := ds.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR || len(gd.Specs) != 1 {
		return "", token.NoPos, false
	}
	vs, ok := gd.Specs[0].(*ast.ValueSpec)
	if !ok || len(vs.Names) != 1 || len(vs.Values) != 0 {
		return "", token.NoPos, false
	}
	if vs.Names[0].Name == "_" {
		return "", token.NoPos, false
	}
	return vs.Names[0].Name, gd.Pos(), true
}

func shortInitIdent(s ast.Stmt) (name string, pos token.Pos, ok bool) {
	as, ok := s.(*ast.AssignStmt)
	if !ok || as.Tok != token.DEFINE || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return "", token.NoPos, false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	if !ok || id.Name == "_" {
		return "", token.NoPos, false
	}
	switch r := as.Rhs[0].(type) {
	case *ast.BasicLit:
		return id.Name, as.Pos(), true
	case *ast.Ident:
		if r.Name == "nil" || r.Name == "false" || r.Name == "true" {
			return id.Name, as.Pos(), true
		}
	}
	return "", token.NoPos, false
}

func stmtMentionsIdent(s ast.Stmt, name string) bool {
	found := false
	ast.Inspect(s, func(n ast.Node) bool {
		if found {
			return false
		}
		id, ok := n.(*ast.Ident)
		if ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func (k Kind) String() string { return string(k) }

func sanitizeNotes(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
