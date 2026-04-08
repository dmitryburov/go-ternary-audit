# Ternary audit

Static audit tool to estimate **Ternary Replacement Potential (TRP)** for a Go codebase by detecting patterns that could be replaced by a ternary operator (if Go had one).

This tool is designed to work on large trees (including repos without a single root `go.mod`) by scanning `.go` files directly and analyzing their AST.

## What it detects

Taxonomy:

1. **Conditional assignment**
   - `if/else` assigns the same variable (single assignment per branch)
   - `default + override`: `x := default; if cond { x = v }`

2. **Conditional return**
   - `if { return A } ; return B`
   - `if/else` where both branches return

3. **Bloated constructor (heuristic)**
   - composite literal or call uses 2+ variables that were computed via (1)

4. **Inline expression (heuristic)**
   - `var x T` (or `x := ""/0/false/nil`) + `if { x = ... }` + a nearby use of `x`

## Exclusions

- Generated files: contains "Code generated" + "DO NOT EDIT" near the top
- Common generated/mock naming: `*_gen.go`, `*.gen.go`, `zz_generated*`, `*mock*`
- Directories: `.git`, `vendor`, `testdata`

## Output metrics

- **TRP**: percent of functions that contain at least one detected pattern
- **TPKL (patterns per KLOC)**: patterns normalized per 1000 LOC
- **LOC delta**: estimated average lines saved per replacement (computed from statement spans; replacement assumed to be 1 line)

## Run

From repository root:

```bash
go run . -root ./tmp/{name_repository}
```

JSON:

```bash
go run . -root ./tmp/{name_repository} -json > report.json
```

## Cross-validation with semgrep

Rules live in `semgrep/ternary.yml`.

Example:

```bash
semgrep --config semgrep/ternary.yml --lang go --exclude-dir testdata --exclude-dir vendor -q ../..
```

