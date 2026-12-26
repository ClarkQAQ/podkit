package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
)

type dispatch struct {
	generic map[int]string
	x86     map[int]int
	legacy  map[int]bool
}

func number(expr ast.Expr) (int, error) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, fmt.Errorf("expected an integer literal, got %T", expr)
	}
	return strconv.Atoi(lit.Value)
}

// Only the outer switch selects the syscall. Inner switches often select flags,
// operations or commands whose numbers overlap the Linux syscall table.
func cases(fn *ast.FuncDecl, add func(int, *ast.CaseClause)) error {
	for _, stmt := range fn.Body.List {
		sw, ok := stmt.(*ast.SwitchStmt)
		if !ok || !isNum(sw.Tag) {
			continue
		}
		for _, c := range sw.Body.List {
			clause := c.(*ast.CaseClause)
			for _, expr := range clause.List {
				n, err := number(expr)
				if err != nil {
					return err
				}
				add(n, clause)
			}
		}
		return nil
	}
	return fmt.Errorf("cannot identify %s dispatch", fn.Name)
}

func isNum(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "num"
}

func (d dispatch) parseNumbers(v *ast.ValueSpec) error {
	if len(v.Values) != 1 {
		return fmt.Errorf("expected x86Numbers array literal")
	}
	array, ok := v.Values[0].(*ast.CompositeLit)
	if !ok {
		return fmt.Errorf("expected x86Numbers array literal")
	}
	for _, elem := range array.Elts {
		pair, ok := elem.(*ast.KeyValueExpr)
		if !ok {
			return fmt.Errorf("expected indexed x86Numbers entry")
		}
		key, err := number(pair.Key)
		if err != nil {
			return err
		}
		target, err := number(pair.Value)
		if err != nil {
			return err
		}
		// translateX86 reserves zero for absent entries except io_setup.
		if target != 0 || key == 206 {
			d.x86[key] = target
		}
	}
	return nil
}

func parseDispatch(dir string) (dispatch, error) {
	d := dispatch{map[int]string{}, map[int]int{}, map[int]bool{}}
	functions := map[string]*ast.FuncDecl{}
	for _, name := range []string{"syscall.go", "socket.go", "x86.go", "x86_numbers.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return d, err
		}
		for _, decl := range file.Decls {
			switch x := decl.(type) {
			case *ast.FuncDecl:
				functions[x.Name.Name] = x
			case *ast.GenDecl:
				for _, spec := range x.Specs {
					v, ok := spec.(*ast.ValueSpec)
					if !ok || v.Names[0].Name != "x86Numbers" {
						continue
					}
					if err := d.parseNumbers(v); err != nil {
						return d, err
					}
				}
			}
		}
	}
	if len(d.x86) == 0 {
		return d, fmt.Errorf("missing x86Numbers")
	}
	for _, name := range []string{"syscall", "socketcall", "translateX86", "legacyX86"} {
		fn := functions[name]
		if fn == nil {
			return d, fmt.Errorf("missing %s", name)
		}
		err := cases(fn, func(n int, clause *ast.CaseClause) {
			switch name {
			case "syscall", "socketcall":
				d.generic[n] = name
			case "legacyX86":
				d.legacy[n] = true
			case "translateX86":
				// Wrapper calls can return a translated number conditionally,
				// with the other branch handled in legacyX86.
				ast.Inspect(clause, func(node ast.Node) bool {
					if r, ok := node.(*ast.ReturnStmt); ok && len(r.Results) == 2 {
						if target, err := number(r.Results[0]); err == nil {
							d.x86[n] = target
						}
					}
					return true
				})
			}
		})
		if err != nil {
			return d, err
		}
	}
	// socket and socketpair create descriptors before socketcall's fd lookup.
	for _, stmt := range functions["socketcall"].Body.List {
		cond, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		bin, ok := cond.Cond.(*ast.BinaryExpr)
		if !ok || bin.Op != token.LOR {
			continue
		}
		for _, op := range []ast.Expr{bin.X, bin.Y} {
			c, ok := op.(*ast.BinaryExpr)
			if ok && c.Op == token.EQL && isNum(c.X) {
				if n, err := number(c.Y); err == nil {
					d.generic[n] = "socketcall"
				}
			}
		}
	}
	return d, d.commonRange(functions["translateX86"])
}

func (d dispatch) commonRange(fn *ast.FuncDecl) error {
	for _, stmt := range fn.Body.List {
		cond, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		bin, ok := cond.Cond.(*ast.BinaryExpr)
		if !ok || bin.Op != token.LAND {
			continue
		}
		lo, lok := bin.X.(*ast.BinaryExpr)
		hi, hok := bin.Y.(*ast.BinaryExpr)
		if !lok || !hok || lo.Op != token.GEQ || hi.Op != token.LEQ || !isNum(lo.X) || !isNum(hi.X) {
			continue
		}
		start, err := number(lo.Y)
		if err != nil {
			return err
		}
		end, err := number(hi.Y)
		if err != nil {
			return err
		}
		for n := start; n <= end; n++ {
			d.x86[n] = n
		}
		return nil
	}
	return fmt.Errorf("cannot find shared syscall range in translateX86")
}

func (d dispatch) route(s syscall) (string, string) {
	n := s.number
	var via string
	if s.platform == "linux/amd64" {
		if d.legacy[n] {
			via = "legacyX86"
		}
		mapped, ok := d.x86[n]
		if !ok {
			if via == "" {
				return "missing", ""
			}
			return "routed", via
		}
		n = mapped
	}
	if via != "" {
		via += "+"
	}
	if handler := d.generic[n]; handler != "" {
		return "routed", via + handler + "(" + strconv.Itoa(n) + ")"
	}
	return "missing", via + "unhandled(" + strconv.Itoa(n) + ")"
}
