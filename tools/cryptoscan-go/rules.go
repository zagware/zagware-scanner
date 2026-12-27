package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

//go:embed rules.json
var rulesJSON []byte

// Asset is the classification-relevant part of a detection. Lookup entries
// override a rule's own fields where they are non-empty.
type Asset struct {
	AssetType string `json:"asset_type"`
	Primitive string `json:"primitive"`
	Family    string `json:"family"`
	Parameter string `json:"parameter"`
	Mode      string `json:"mode"`
}

func (a Asset) override(b Asset) Asset {
	if b.AssetType != "" {
		a.AssetType = b.AssetType
	}
	if b.Primitive != "" {
		a.Primitive = b.Primitive
	}
	if b.Family != "" {
		a.Family = b.Family
	}
	if b.Parameter != "" {
		a.Parameter = b.Parameter
	}
	if b.Mode != "" {
		a.Mode = b.Mode
	}
	return a
}

type ParamFrom struct {
	Via   string `json:"via"` // callee | symbol | int | byte_len | asset
	Arg   int    `json:"arg"`
	Table string `json:"table"`
}

type ValuesFrom struct {
	From  string `json:"from"` // value | elements
	Table string `json:"table"`
}

type GoRule struct {
	ID            string      `json:"id"`
	Match         string      `json:"match"` // call | ref | block_mode | field | value
	Symbols       []string    `json:"symbols"`
	Type          string      `json:"type"`
	Field         string      `json:"field"`
	Assign        bool        `json:"assign"`
	Values        *ValuesFrom `json:"values"`
	BlockArg      int         `json:"block_arg"`
	ProvidesBlock bool        `json:"provides_block"`
	ParameterFrom *ParamFrom  `json:"parameter_from"`
	Note          string      `json:"note"`
	Asset
}

type KeyAlgo struct {
	Family    string `json:"family"`
	Primitive string `json:"primitive"`
	Parameter string `json:"parameter"`
	Size      string `json:"size"` // rsa | ec | dsa | dh | ""
	OID       string `json:"oid"`
}

type KeyRule struct {
	ID           string `json:"id"`
	PEMType      string `json:"pem_type"`
	Format       string `json:"format"`
	OID          string `json:"oid"`
	MaterialType string `json:"material_type"`
	Evidence     string `json:"evidence"`
	Note         string `json:"note"`
}

type Rules struct {
	Schema     int               `json:"schema"`
	Header     map[string]string `json:"header"`
	Vocabulary struct {
		AssetTypes []string `json:"asset_types"`
		Primitives []string `json:"primitives"`
		Families   []string `json:"families"`
	} `json:"vocabulary"`
	Lookups           map[string]map[string]string `json:"lookups"`
	AssetLookups      map[string]map[string]Asset  `json:"asset_lookups"`
	GoRules           []GoRule                     `json:"go_rules"`
	KeyOIDs           map[string]KeyAlgo           `json:"key_oids"`
	CurveOIDs         map[string]string            `json:"curve_oids"`
	SSHKeyTypes       map[string]KeyAlgo           `json:"ssh_key_types"`
	EncryptedPEMTypes []string                     `json:"encrypted_pem_types"`
	KeyRules          []KeyRule                    `json:"key_rules"`

	// Indexes built by index().
	bySymbol     map[string][]*GoRule // call and block_mode rules
	byValue      map[string][]*GoRule // value rules
	byRef        map[string][]*GoRule
	byType       map[string][]*GoRule // field rules, composite-literal form
	byField      map[string][]*GoRule // field rules with assign: true
	importPaths  map[string]bool      // every import path a Go rule can fire on
	pemRules     map[string]*KeyRule
	encryptedPEM map[string]bool
	sshLineRule  *KeyRule
}

var (
	goRuleID  = regexp.MustCompile(`^ZCB-GO-[0-9]{4}$`)
	keyRuleID = regexp.MustCompile(`^ZCB-KEY-[0-9]{4}$`)
)

func loadRules(data []byte) (*Rules, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Rules
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("rules.json: %w", err)
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("rules.json: %w", err)
	}
	r.index()
	return &r, nil
}

func set(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// validate rejects any rule the scanner could not classify: every family,
// primitive and asset type must be in the shared vocabulary, ids unique and
// well-formed, and every referenced table present.
func (r *Rules) validate() error {
	families, prims, types := set(r.Vocabulary.Families), set(r.Vocabulary.Primitives), set(r.Vocabulary.AssetTypes)
	checkAsset := func(where string, a Asset, partial bool) error {
		if (!partial || a.Family != "") && !families[a.Family] {
			return fmt.Errorf("%s: family %q not in vocabulary", where, a.Family)
		}
		if (!partial || a.Primitive != "") && !prims[a.Primitive] {
			return fmt.Errorf("%s: primitive %q not in vocabulary", where, a.Primitive)
		}
		if (!partial || a.AssetType != "") && !types[a.AssetType] {
			return fmt.Errorf("%s: asset_type %q not in vocabulary", where, a.AssetType)
		}
		if a.Mode != strings.ToLower(a.Mode) {
			return fmt.Errorf("%s: mode %q must be lowercase", where, a.Mode)
		}
		return nil
	}
	for name, tbl := range r.AssetLookups {
		for k, a := range tbl {
			if err := checkAsset("asset_lookups."+name+"."+k, a, true); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	for i := range r.GoRules {
		g := &r.GoRules[i]
		if !goRuleID.MatchString(g.ID) || seen[g.ID] {
			return fmt.Errorf("go rule %q: malformed or duplicate id", g.ID)
		}
		seen[g.ID] = true
		if g.Note == "" {
			return fmt.Errorf("%s: missing note", g.ID)
		}
		// block_mode takes its family from the block's rule; field, value
		// and asset-argument rules may take theirs from the lookup entry.
		partial := g.Match == "block_mode" || g.Match == "field" || g.Match == "value" ||
			(g.ParameterFrom != nil && g.ParameterFrom.Via == "asset")
		if err := checkAsset(g.ID, g.Asset, partial); err != nil {
			return err
		}
		switch g.Match {
		case "call", "ref", "block_mode":
			if len(g.Symbols) == 0 {
				return fmt.Errorf("%s: no symbols", g.ID)
			}
			for _, s := range g.Symbols {
				if !strings.Contains(s, ".") {
					return fmt.Errorf("%s: symbol %q is not <import path>.<name>", g.ID, s)
				}
			}
		case "field":
			if g.Type == "" || g.Field == "" || g.Values == nil {
				return fmt.Errorf("%s: field rule needs type, field and values", g.ID)
			}
			if g.Values.From != "value" && g.Values.From != "elements" {
				return fmt.Errorf("%s: values.from %q", g.ID, g.Values.From)
			}
			if _, ok := r.AssetLookups[g.Values.Table]; !ok {
				return fmt.Errorf("%s: unknown asset lookup %q", g.ID, g.Values.Table)
			}
		case "value":
			if len(g.Symbols) == 0 || g.Values == nil || g.Values.From != "value" {
				return fmt.Errorf("%s: value rule needs symbols and values.from \"value\"", g.ID)
			}
			tbl, ok := r.AssetLookups[g.Values.Table]
			if !ok {
				return fmt.Errorf("%s: unknown asset lookup %q", g.ID, g.Values.Table)
			}
			for _, s := range g.Symbols {
				if _, ok := tbl[s]; !ok {
					return fmt.Errorf("%s: symbol %q not in asset lookup %q", g.ID, s, g.Values.Table)
				}
			}
		default:
			return fmt.Errorf("%s: unknown match %q", g.ID, g.Match)
		}
		if p := g.ParameterFrom; p != nil {
			switch p.Via {
			case "callee", "symbol", "byte_len":
				if _, ok := r.Lookups[p.Table]; !ok {
					return fmt.Errorf("%s: unknown lookup %q", g.ID, p.Table)
				}
			case "asset":
				if _, ok := r.AssetLookups[p.Table]; !ok {
					return fmt.Errorf("%s: unknown asset lookup %q", g.ID, p.Table)
				}
			case "int":
				if _, ok := r.Lookups[p.Table]; p.Table != "" && !ok {
					return fmt.Errorf("%s: unknown lookup %q", g.ID, p.Table)
				}
			default:
				return fmt.Errorf("%s: unknown parameter_from.via %q", g.ID, p.Via)
			}
		}
	}
	keyAlgo := func(where string, k KeyAlgo) error {
		if !families[k.Family] || !prims[k.Primitive] {
			return fmt.Errorf("%s: family/primitive %q/%q not in vocabulary", where, k.Family, k.Primitive)
		}
		return nil
	}
	for oid, k := range r.KeyOIDs {
		if err := keyAlgo("key_oids."+oid, k); err != nil {
			return err
		}
	}
	for t, k := range r.SSHKeyTypes {
		if err := keyAlgo("ssh_key_types."+t, k); err != nil {
			return err
		}
	}
	for _, k := range r.KeyRules {
		if !keyRuleID.MatchString(k.ID) || seen[k.ID] || k.ID == "ZCB-KEY-0001" {
			return fmt.Errorf("key rule %q: malformed, duplicate or reserved id", k.ID)
		}
		seen[k.ID] = true
		if k.Note == "" || k.Evidence == "" {
			return fmt.Errorf("%s: missing note or evidence", k.ID)
		}
		if k.MaterialType != "private-key" && k.MaterialType != "public-key" {
			return fmt.Errorf("%s: material_type %q", k.ID, k.MaterialType)
		}
		if _, ok := r.KeyOIDs[k.OID]; k.OID != "" && !ok {
			return fmt.Errorf("%s: oid %q not in key_oids", k.ID, k.OID)
		}
	}
	return nil
}

func (r *Rules) index() {
	r.bySymbol = map[string][]*GoRule{}
	r.byValue = map[string][]*GoRule{}
	r.byRef = map[string][]*GoRule{}
	r.byType = map[string][]*GoRule{}
	r.byField = map[string][]*GoRule{}
	r.importPaths = map[string]bool{}
	addPath := func(sym string) {
		if i := strings.LastIndexByte(sym, '.'); i > 0 {
			r.importPaths[sym[:i]] = true
		}
	}
	for i := range r.GoRules {
		g := &r.GoRules[i]
		switch g.Match {
		case "call", "block_mode":
			for _, s := range g.Symbols {
				r.bySymbol[s] = append(r.bySymbol[s], g)
				addPath(s)
			}
		case "ref":
			for _, s := range g.Symbols {
				r.byRef[s] = append(r.byRef[s], g)
				addPath(s)
			}
		case "value":
			for _, s := range g.Symbols {
				r.byValue[s] = append(r.byValue[s], g)
				addPath(s)
			}
		case "field":
			r.byType[g.Type] = append(r.byType[g.Type], g)
			addPath(g.Type)
			if g.Assign {
				r.byField[g.Field] = append(r.byField[g.Field], g)
			}
		}
	}
	r.pemRules = map[string]*KeyRule{}
	for i := range r.KeyRules {
		k := &r.KeyRules[i]
		if k.Format == "ssh_public_line" {
			r.sshLineRule = k
		} else {
			r.pemRules[k.PEMType] = k
		}
	}
	r.encryptedPEM = set(r.EncryptedPEMTypes)
}

// lookupAsset resolves sym in an asset table: an exact key first, then glob
// keys (path.Match, in sorted order so the result is deterministic). "$name"
// in a glob entry's parameter becomes the identifier part of sym, "$rest" the
// part a trailing "*" matched ("MLKEM*" on MLKEM1024 gives 1024).
func (r *Rules) lookupAsset(table, sym string) (Asset, bool) {
	tbl := r.AssetLookups[table]
	if a, ok := tbl[sym]; ok {
		return a, true
	}
	var globs []string
	for k := range tbl {
		if strings.ContainsAny(k, "*?[") {
			globs = append(globs, k)
		}
	}
	sort.Strings(globs)
	for _, k := range globs {
		if ok, _ := path.Match(k, sym); ok {
			a := tbl[k]
			switch a.Parameter {
			case "$name":
				a.Parameter = sym[strings.LastIndexByte(sym, '.')+1:]
			case "$rest":
				a.Parameter = strings.TrimPrefix(sym, strings.TrimSuffix(k, "*"))
			}
			return a, true
		}
	}
	return Asset{}, false
}
