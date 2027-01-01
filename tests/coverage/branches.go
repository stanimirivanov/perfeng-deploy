package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Insert probes only into an isolated copy. Wrap a condition as a whole
// to preserve short circuiting, direct recover and single evaluation.
type probes []string

func (p *probes) instrument(file string, src []byte) (string, []byte) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, 0)
	must(err)
	type edit struct {
		offset int
		text   string
	}
	var edits []edit
	insert := func(pos token.Pos, text string) { edits = append(edits, edit{fset.Position(pos).Offset, text}) }
	id := func(pos token.Pos, label string) int {
		*p = append(*p, fset.Position(pos).String()+" "+label)
		return len(*p) - 1
	}
	cond := func(x ast.Expr) {
		i := id(x.Pos(), "false")
		id(x.Pos(), "true")
		insert(x.Pos(), fmt.Sprintf("probeCondition(%d, ", i))
		insert(x.End(), ")")
	}
	hit := func(pos token.Pos, label string) string { return fmt.Sprintf(";probeEdge(%d);", id(pos, label)) }
	arms := func(body *ast.BlockStmt) {
		fallback := false
		for _, stmt := range body.List {
			c := stmt.(*ast.CaseClause)
			if c.List == nil {
				fallback = true
			}
			insert(c.Colon+1, hit(c.Pos(), "case"))
		}
		if !fallback {
			insert(body.Rbrace, ";default:"+hit(body.Rbrace, "no match"))
		}
	}
	ast.Inspect(f, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.IfStmt:
			cond(n.Cond)
		case *ast.ForStmt:
			if n.Cond != nil {
				cond(n.Cond)
			}
		case *ast.RangeStmt:
			insert(n.Body.Lbrace+1, hit(n.Pos(), "next"))
			insert(n.End(), hit(n.Pos(), "done"))
		case *ast.SwitchStmt:
			arms(n.Body)
		case *ast.TypeSwitchStmt:
			arms(n.Body)
		case *ast.SelectStmt:
			panic("unmapped select")
		case *ast.CallExpr:
			if ident, ok := n.Fun.(*ast.Ident); ok && ident.Name == "require" {
				cond(n.Args[0])
				(*p)[len(*p)-2] += " required refusal"
			}
		}
		return true
	})
	slices.SortStableFunc(edits, func(a, b edit) int { return a.offset - b.offset })
	var out strings.Builder
	previous := 0
	for _, e := range edits {
		out.Write(src[previous:e.offset])
		out.WriteString(e.text)
		previous = e.offset
	}
	out.Write(src[previous:])
	return f.Name.Name, []byte(out.String())
}

func (p *probes) stage(root, output string, files []string) {
	for _, path := range files {
		pkg, src := p.instrument(path, read(path))
		dest := filepath.Join(root, path)
		must(os.WriteFile(dest, src, 0600))
		code := fmt.Sprintf(`package %s
import ("os";"strconv";"sync")
var probeSeen sync.Map
func probeCondition(id int,ok bool) bool {
 if ok {id++}
 probeEdge(id)
 return ok
}
func probeEdge(id int) {
 if _,loaded:=probeSeen.LoadOrStore(id,true);loaded{return}
 path:=%q+strconv.Itoa(id)
 if err:=os.WriteFile(path,[]byte("hit"),0600);err!=nil{panic(err)}
}
`, pkg, output+"/")
		must(os.WriteFile(filepath.Join(filepath.Dir(dest), "zz_probe.go"), []byte(code), 0600))
	}
}

func (p probes) count(output string) int {
	entries, err := os.ReadDir(output)
	must(err)
	hit := map[int]bool{}
	for _, e := range entries {
		i, err := strconv.Atoi(e.Name())
		must(err)
		if i < 0 || i >= len(p) || hit[i] || e.Name() != strconv.Itoa(i) || string(read(filepath.Join(output, e.Name()))) != "hit" {
			panic("unexpected decision observation")
		}
		hit[i] = true
	}
	for i, label := range p {
		if !hit[i] {
			fmt.Println("uncovered", label)
			if strings.HasSuffix(label, " required refusal") {
				panic("missing release safety refusal")
			}
		}
	}
	return len(hit)
}
