package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const goDetector = "zagware:go"

// assignment records one value bound to a name: x := v, x = v, var x = v,
// or the idx-th result of a multi-value call (x, err := f()).
type assignment struct {
	rhs   ast.Expr
	idx   int
	multi bool
}

// scope is a name-based approximation of Go scoping: one per top-level
// declaration, with the file's package-level declarations as its parent. It
// only ever answers "what single value was this name bound to", so imprecision
// costs a parameter ("" instead of a key size), never a detection.
type scope struct {
	parent  *scope
	assigns map[string][]assignment
	arrays  map[string]int // var k [N]byte
}

func newScope(parent *scope) *scope {
	return &scope{parent: parent, assigns: map[string][]assignment{}, arrays: map[string]int{}}
}

func (s *scope) add(name string, a assignment) {
	if name != "_" {
		s.assigns[name] = append(s.assigns[name], a)
	}
}

func (s *scope) addSpec(vs *ast.ValueSpec) {
	switch {
	case len(vs.Values) == len(vs.Names):
		for i, n := range vs.Names {
			s.add(n.Name, assignment{rhs: vs.Values[i]})
		}
	case len(vs.Values) == 1:
		for i, n := range vs.Names {
			s.add(n.Name, assignment{rhs: vs.Values[0], idx: i, multi: true})
		}
	case len(vs.Values) == 0:
		if n, ok := byteArrayLen(vs.Type); ok {
			for _, name := range vs.Names {
				s.arrays[name.Name] = n
			}
		}
	}
}

func (s *scope) addAssign(as *ast.AssignStmt) {
	if as.Tok != token.DEFINE && as.Tok != token.ASSIGN {
		return
	}
	for i, l := range as.Lhs {
		id, ok := l.(*ast.Ident)
		if !ok {
			continue
		}
		if len(as.Lhs) == len(as.Rhs) {
			s.add(id.Name, assignment{rhs: as.Rhs[i]})
		} else if len(as.Rhs) == 1 {
			s.add(id.Name, assignment{rhs: as.Rhs[0], idx: i, multi: true})
		}
	}
}

// collect records every binding under n (including nested function literals).
func (s *scope) collect(n ast.Node) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			s.addAssign(n)
		case *ast.ValueSpec:
			s.addSpec(n)
		}
		return true
	})
}

// binding returns the single value a name is bound to, innermost scope first.
func (s *scope) binding(name string) (assignment, bool) {
	for sc := s; sc != nil; sc = sc.parent {
		if as, ok := sc.assigns[name]; ok {
			if len(as) == 1 {
				return as[0], true
			}
			return assignment{}, false
		}
		if _, ok := sc.arrays[name]; ok {
			return assignment{}, false
		}
	}
	return assignment{}, false
}

func (s *scope) arrayLen(name string) (int, bool) {
	for sc := s; sc != nil; sc = sc.parent {
		if _, ok := sc.assigns[name]; ok {
			return 0, false
		}
		if n, ok := sc.arrays[name]; ok {
			return n, true
		}
	}
	return 0, false
}

type goFile struct {
	rules    *Rules
	rel      string
	fset     *token.FileSet
	imports  map[string]string // local package name -> import path
	consumed map[ast.Node]bool // argument nodes a consumer rule already accounted for
	out      []Detection
	// Per top-level declaration, for the non-security heuristic (context.go);
	// parents and names are built lazily, only for MD5/SHA-1 calls.
	decl    ast.Decl
	parents map[ast.Node]ast.Node
	names   map[string]*nameInfo
	memo    map[nameDepth]int // name(id, depth) results, so flow is linear in uses
}

// scanGoSource parses one Go file (never type-checks, imports or builds it)
// and applies the Go rules. A file that does not parse is skipped and counted.
func scanGoSource(rel string, src []byte, rules *Rules, st *stats) []Detection {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, parser.SkipObjectResolution)
	if err != nil {
		st.parseErrors++
		st.decline(rel, reasonParseError)
		return nil
	}
	g := &goFile{rules: rules, rel: rel, fset: fset, imports: map[string]string{}, consumed: map[ast.Node]bool{}}
	relevant := false
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := defaultPackageName(p)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		// Dot and blank imports bind no selector name.
		if name == "." || name == "_" {
			continue
		}
		g.imports[name] = p
		relevant = relevant || rules.importPaths[p]
	}
	if !relevant {
		return nil
	}
	fileScope := newScope(nil)
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					fileScope.addSpec(vs)
				}
			}
		}
	}
	for _, d := range f.Decls {
		s := newScope(fileScope)
		s.collect(d)
		g.decl, g.parents, g.names, g.memo = d, nil, nil, nil
		g.inspect(d, s)
	}
	return g.out
}

var majorVersion = regexp.MustCompile(`^v[0-9]+$`)

// defaultPackageName is the name an unaliased import binds: the last path
// element, skipping a /vN major-version suffix and trimming a gopkg.in-style
// .vN suffix.
func defaultPackageName(p string) string {
	parts := strings.Split(p, "/")
	name := parts[len(parts)-1]
	if majorVersion.MatchString(name) && len(parts) > 1 {
		name = parts[len(parts)-2]
	}
	if i := strings.Index(name, ".v"); i > 0 && majorVersion.MatchString(name[i+1:]) {
		name = name[:i]
	}
	return name
}

// symbol resolves pkg.Name to "<import path>.Name" when pkg is an imported
// package name; "" otherwise (methods, fields, local variables).
func (g *goFile) symbol(e ast.Expr) string {
	sel, ok := unparen(e).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	p, ok := g.imports[id.Name]
	if !ok {
		return ""
	}
	return p + "." + sel.Sel.Name
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// resolve follows a name through single, single-valued bindings.
func resolve(e ast.Expr, s *scope) ast.Expr {
	for range 8 {
		e = unparen(e)
		id, ok := e.(*ast.Ident)
		if !ok {
			return e
		}
		a, ok := s.binding(id.Name)
		if !ok || a.multi {
			return e
		}
		e = a.rhs
	}
	return e
}

func (g *goFile) line(n ast.Node) int { return g.fset.Position(n.Pos()).Line }

func (g *goFile) inspect(root ast.Node, s *scope) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || g.consumed[n] {
			return true
		}
		switch n := n.(type) {
		case *ast.CallExpr:
			g.call(n, s)
			for _, arg := range n.Args {
				g.value(arg)
			}
		case *ast.SelectorExpr:
			for _, r := range g.rules.byRef[g.symbol(n)] {
				g.emit(r.Asset, r.ID, g.symbol(n), n)
			}
		case *ast.CompositeLit:
			for _, r := range g.rules.byType[g.symbol(n.Type)] {
				for _, el := range n.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == r.Field {
						g.field(r, kv.Value, s)
					}
				}
			}
			for _, el := range n.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					el = kv.Value
				}
				g.value(el)
			}
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) {
				break
			}
			for i, l := range n.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok {
					for _, r := range g.rules.byField[sel.Sel.Name] {
						g.field(r, n.Rhs[i], s)
					}
				}
			}
		}
		return true
	})
}

func (g *goFile) emit(a Asset, ruleID, evidence string, at ast.Node) {
	g.out = append(g.out, Detection{
		AssetType: a.AssetType, Primitive: a.Primitive, Family: a.Family, Parameter: a.Parameter,
		Mode: a.Mode, FilePath: g.rel, Line: g.line(at), RuleID: ruleID, Evidence: evidence,
		Detector: goDetector,
	})
}

func (g *goFile) call(c *ast.CallExpr, s *scope) {
	sym := g.symbol(c.Fun)
	if sym == "" {
		return
	}
	for _, r := range g.rules.bySymbol[sym] {
		switch r.Match {
		case "call":
			a, evidence := r.Asset, sym
			if p := r.ParameterFrom; p != nil && p.Via == "asset" {
				entry, argSym, ok := g.assetArg(p, c, s)
				if !ok {
					continue
				}
				a, evidence = a.override(entry), sym+"("+path.Base(argSym)+")"
			} else if p != nil {
				a.Parameter = g.parameter(p, c, sym, s)
			}
			g.emit(a, r.ID, evidence, c)
			if a.Primitive == "hash" && (a.Family == "MD5" || a.Family == "SHA-1") && g.nonSecurity(c) {
				g.out[len(g.out)-1].Context = contextNonSecurity
			}
		case "block_mode":
			if a, ok := g.blockOf(c, r.BlockArg, s); ok {
				a.AssetType, a.Primitive, a.Mode = r.AssetType, r.Primitive, r.Mode
				g.emit(a, r.ID, sym, c)
			}
		}
	}
}

// value reports a value rule's symbol used as a value: a call argument or a
// composite-literal element (a map literal's values, never its keys). Only a
// direct reference counts, so comparisons, switch cases and method calls on
// the constant (crypto.SHA256.New()) are never a detection here.
func (g *goFile) value(e ast.Expr) {
	sym := g.symbol(e)
	if sym == "" {
		return
	}
	for _, r := range g.rules.byValue[sym] {
		entry, _ := g.rules.lookupAsset(r.Values.Table, sym)
		g.emit(r.Asset.override(entry), r.ID, sym, e)
	}
}

// assetArg resolves a rule's argument (a call such as ecdh.P256(), or a
// symbol, directly or through a local binding) through an asset lookup. The
// detection takes the entry's family and parameter; an argument that does not
// resolve yields no detection, because the rule's own family would be a guess.
// A resolved call is consumed so it is not reported again on its own.
func (g *goFile) assetArg(p *ParamFrom, c *ast.CallExpr, s *scope) (Asset, string, bool) {
	if p.Arg >= len(c.Args) {
		return Asset{}, "", false
	}
	e := resolve(c.Args[p.Arg], s)
	ce, isCall := e.(*ast.CallExpr)
	if isCall {
		e = ce.Fun
	}
	sym := g.symbol(e)
	entry, ok := g.rules.lookupAsset(p.Table, sym)
	if !ok {
		return Asset{}, "", false
	}
	if isCall {
		g.consumed[ce] = true
	}
	return entry, sym, true
}

// blockOf finds the block cipher behind a mode constructor's block argument:
// a local name bound (directly or as the first of several results) to a call
// of a provides_block rule. Unknown block ciphers yield no detection at all,
// because a mode without its cipher has no family to classify.
func (g *goFile) blockOf(c *ast.CallExpr, arg int, s *scope) (Asset, bool) {
	if arg >= len(c.Args) {
		return Asset{}, false
	}
	id, ok := unparen(c.Args[arg]).(*ast.Ident)
	if !ok {
		return Asset{}, false
	}
	a, ok := s.binding(id.Name)
	if !ok || (a.multi && a.idx != 0) {
		return Asset{}, false
	}
	bc, ok := unparen(a.rhs).(*ast.CallExpr)
	if !ok {
		return Asset{}, false
	}
	bsym := g.symbol(bc.Fun)
	for _, br := range g.rules.bySymbol[bsym] {
		if br.ProvidesBlock {
			asset := br.Asset
			if br.ParameterFrom != nil {
				asset.Parameter = g.parameter(br.ParameterFrom, bc, bsym, s)
			}
			return asset, true
		}
	}
	return Asset{}, false
}

func (g *goFile) parameter(p *ParamFrom, c *ast.CallExpr, sym string, s *scope) string {
	tbl := g.rules.Lookups[p.Table]
	if p.Via == "callee" {
		return tbl[sym]
	}
	if p.Arg >= len(c.Args) {
		return ""
	}
	arg := c.Args[p.Arg]
	switch p.Via {
	case "symbol":
		// The argument is either a call (elliptic.P256()) or a function
		// value (sha256.New). A call consumed here is not reported again on
		// its own (ecdsa.GenerateKey(elliptic.P256(), ...) is one asset).
		e := resolve(arg, s)
		if ce, ok := e.(*ast.CallExpr); ok {
			g.consumed[ce] = true
			e = ce.Fun
		}
		// crypto.SHA256.New: the New method of a crypto.Hash constant.
		if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel.Name == "New" {
			if h := g.symbol(sel.X); h != "" {
				return tbl[h]
			}
		}
		return tbl[g.symbol(e)]
	case "int":
		n, ok := intValue(arg, s)
		if !ok {
			return ""
		}
		v := strconv.FormatInt(n, 10)
		if p.Table != "" {
			return tbl[v]
		}
		return v
	case "byte_len":
		if n, ok := byteLen(arg, s); ok {
			return tbl[strconv.Itoa(n)]
		}
	}
	return ""
}

func intValue(e ast.Expr, s *scope) (int64, bool) {
	lit, ok := resolve(e, s).(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	n, err := strconv.ParseInt(lit.Value, 0, 64)
	return n, err == nil
}

func isByte(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && (id.Name == "byte" || id.Name == "uint8")
}

// byteArrayLen matches the type [N]byte with a literal N.
func byteArrayLen(t ast.Expr) (int, bool) {
	at, ok := t.(*ast.ArrayType)
	if !ok || at.Len == nil || !isByte(at.Elt) {
		return 0, false
	}
	lit, ok := at.Len.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	n, err := strconv.Atoi(lit.Value)
	return n, err == nil
}

func isByteSlice(t ast.Expr) bool {
	at, ok := t.(*ast.ArrayType)
	return ok && at.Len == nil && isByte(at.Elt)
}

// byteLen is the length of a key whose size is trivially visible:
// make([]byte, N), []byte("literal"), []byte{...}, [N]byte{...}, or k[:] of a
// var k [N]byte.
func byteLen(e ast.Expr, s *scope) (int, bool) {
	switch e := resolve(e, s).(type) {
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) >= 2 && isByteSlice(e.Args[0]) {
			n, ok := intValue(e.Args[1], s)
			return int(n), ok
		}
		if isByteSlice(e.Fun) && len(e.Args) == 1 {
			if lit, ok := resolve(e.Args[0], s).(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v, err := strconv.Unquote(lit.Value)
				return len(v), err == nil
			}
		}
	case *ast.CompositeLit:
		if n, ok := byteArrayLen(e.Type); ok {
			return n, true
		}
		if isByteSlice(e.Type) {
			for _, el := range e.Elts {
				if _, kv := el.(*ast.KeyValueExpr); kv {
					return 0, false
				}
			}
			return len(e.Elts), true
		}
	case *ast.SliceExpr:
		if e.Low != nil || e.High != nil {
			return 0, false
		}
		if id, ok := unparen(e.X).(*ast.Ident); ok {
			if n, ok := s.arrayLen(id.Name); ok {
				return n, true
			}
		}
		if cl, ok := resolve(e.X, s).(*ast.CompositeLit); ok {
			return byteArrayLen(cl.Type)
		}
	}
	return 0, false
}

// field handles a value in a recognised field position (composite-literal
// key or x.Field = v). Only values that resolve through the rule's asset
// lookup count, so tls.Version* elsewhere (comparisons, switch cases) is
// never a detection.
func (g *goFile) field(r *GoRule, v ast.Expr, s *scope) {
	e := resolve(v, s)
	switch r.Values.From {
	case "value":
		g.fieldValue(r, e, v)
	case "elements":
		cl, ok := e.(*ast.CompositeLit)
		if !ok {
			return
		}
		for _, el := range cl.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				el = kv.Value
			}
			g.fieldValue(r, resolve(el, s), el)
		}
	}
}

func (g *goFile) fieldValue(r *GoRule, e ast.Expr, at ast.Node) {
	sym := g.symbol(e)
	if sym == "" {
		return
	}
	entry, ok := g.rules.lookupAsset(r.Values.Table, sym)
	if !ok {
		return
	}
	g.emit(r.Asset.override(entry), r.ID, r.Type+"."+r.Field+"="+path.Base(sym), at)
}
