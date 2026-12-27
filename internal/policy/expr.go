package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxExpressionLength = 1024
	maxRegexLength      = 512
)

// ValueKind is the type of an expression literal or evaluated value.
type ValueKind int

const (
	KindNull ValueKind = iota
	KindString
	KindInt
	KindBool
)

// Expr is a parsed policy expression. Concrete nodes are the exported *Expr
// types below; the interface is closed to this package.
type Expr interface {
	exprNode()
}

// LiteralExpr is an integer, string, boolean or null literal.
type LiteralExpr struct {
	Kind ValueKind
	Str  string
	Int  int
	Bool bool
}

// FieldExpr is a request field such as req.user_agent.
type FieldExpr struct {
	Name string
}

// UnaryExpr is a logical negation.
type UnaryExpr struct {
	Op string
	X  Expr
}

// BinaryExpr is a logical or comparison expression.
type BinaryExpr struct {
	Op   string
	X, Y Expr
}

// CallExpr is a shared-list or CIDR helper call.
type CallExpr struct {
	Name string
	Args []Expr

	prefix   netip.Prefix
	listName string
}

// MethodExpr is a string method call such as req.user_agent.contains("x").
type MethodExpr struct {
	Receiver Expr
	Method   string
	Args     []Expr

	re *regexp.Regexp
}

func (*LiteralExpr) exprNode() {}
func (*FieldExpr) exprNode()   {}
func (*UnaryExpr) exprNode()   {}
func (*BinaryExpr) exprNode()  {}
func (*CallExpr) exprNode()    {}
func (*MethodExpr) exprNode()  {}

var fieldTypes = map[string]ValueKind{
	"site_id":            KindString,
	"action":             KindString,
	"hostname":           KindString,
	"path":               KindString,
	"method":             KindString,
	"user_agent":         KindString,
	"ua":                 KindString,
	"browser":            KindString,
	"os":                 KindString,
	"device":             KindString,
	"origin":             KindString,
	"language":           KindString,
	"country":            KindString,
	"asn":                KindString,
	"network":            KindString,
	"ip":                 KindString,
	"trust_state":        KindString,
	"agent_class":        KindString,
	"agent_verified":     KindBool,
	"risk":               KindInt,
	"solve_ms":           KindInt,
	"challenges_per_min": KindInt,
	"visitor_id":         KindString,
	"time":               KindInt,
}

var uaFields = map[string]bool{
	"user_agent": true,
	"ua":         true,
	"browser":    true,
	"os":         true,
	"device":     true,
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokInt
	tokString
	tokLParen
	tokRParen
	tokComma
	tokDot
	tokOr
	tokAnd
	tokNot
	tokEq
	tokNe
	tokLt
	tokLe
	tokGt
	tokGe
)

type token struct {
	kind tokenKind
	text string
	pos  int
}

func tokenDesc(t token) string {
	if t.text != "" {
		return fmt.Sprintf("%q", t.text)
	}
	switch t.kind {
	case tokEOF:
		return "end of expression"
	case tokLParen:
		return "'('"
	case tokRParen:
		return "')'"
	case tokComma:
		return "','"
	case tokDot:
		return "'.'"
	case tokOr:
		return "'||'"
	case tokAnd:
		return "'&&'"
	case tokNot:
		return "'!'"
	case tokEq:
		return "'=='"
	case tokNe:
		return "'!='"
	case tokLt:
		return "'<'"
	case tokLe:
		return "'<='"
	case tokGt:
		return "'>'"
	case tokGe:
		return "'>='"
	default:
		return "token"
	}
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func lex(src string) ([]token, error) {
	tokens := make([]token, 0, 16)
	for i := 0; i < len(src); {
		c := src[i]
		if isSpace(c) {
			i++
			continue
		}
		start := i
		switch {
		case isIdentStart(c):
			i++
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			tokens = append(tokens, token{kind: tokIdent, text: src[start:i], pos: start})
		case c >= '0' && c <= '9':
			i++
			for i < len(src) && src[i] >= '0' && src[i] <= '9' {
				i++
			}
			tokens = append(tokens, token{kind: tokInt, text: src[start:i], pos: start})
		case c == '"' || c == '\'':
			s, next, err := lexString(src, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, token{kind: tokString, text: s, pos: start})
			i = next
		default:
			switch c {
			case '(':
				tokens = append(tokens, token{kind: tokLParen, pos: start})
				i++
			case ')':
				tokens = append(tokens, token{kind: tokRParen, pos: start})
				i++
			case ',':
				tokens = append(tokens, token{kind: tokComma, pos: start})
				i++
			case '.':
				tokens = append(tokens, token{kind: tokDot, pos: start})
				i++
			case '|':
				if i+1 >= len(src) || src[i+1] != '|' {
					return nil, fmt.Errorf("unexpected character %q at byte %d", c, i)
				}
				tokens = append(tokens, token{kind: tokOr, pos: start})
				i += 2
			case '&':
				if i+1 >= len(src) || src[i+1] != '&' {
					return nil, fmt.Errorf("unexpected character %q at byte %d", c, i)
				}
				tokens = append(tokens, token{kind: tokAnd, pos: start})
				i += 2
			case '!':
				if i+1 < len(src) && src[i+1] == '=' {
					tokens = append(tokens, token{kind: tokNe, pos: start})
					i += 2
				} else {
					tokens = append(tokens, token{kind: tokNot, pos: start})
					i++
				}
			case '=':
				if i+1 >= len(src) || src[i+1] != '=' {
					return nil, fmt.Errorf("unexpected character %q at byte %d", c, i)
				}
				tokens = append(tokens, token{kind: tokEq, pos: start})
				i += 2
			case '<':
				if i+1 < len(src) && src[i+1] == '=' {
					tokens = append(tokens, token{kind: tokLe, pos: start})
					i += 2
				} else {
					tokens = append(tokens, token{kind: tokLt, pos: start})
					i++
				}
			case '>':
				if i+1 < len(src) && src[i+1] == '=' {
					tokens = append(tokens, token{kind: tokGe, pos: start})
					i += 2
				} else {
					tokens = append(tokens, token{kind: tokGt, pos: start})
					i++
				}
			default:
				return nil, fmt.Errorf("unexpected character %q at byte %d", c, i)
			}
		}
	}
	tokens = append(tokens, token{kind: tokEOF, pos: len(src)})
	return tokens, nil
}

func lexString(src string, start int) (string, int, error) {
	quote := src[start]
	var b strings.Builder
	for i := start + 1; i < len(src); {
		c := src[i]
		if c == quote {
			return b.String(), i + 1, nil
		}
		if c == '\n' || c == '\r' {
			return "", 0, fmt.Errorf("unterminated string literal at byte %d", start)
		}
		if c == '\\' {
			i++
			if i >= len(src) {
				return "", 0, fmt.Errorf("unterminated escape sequence at byte %d", i)
			}
			switch src[i] {
			case '\\':
				b.WriteByte('\\')
			case '"':
				b.WriteByte('"')
			case '\'':
				b.WriteByte('\'')
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				return "", 0, fmt.Errorf("unknown escape sequence \\%c at byte %d", src[i], i)
			}
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}
	return "", 0, fmt.Errorf("unterminated string literal at byte %d", start)
}

type parser struct {
	tokens []token
	pos    int
}

// Parse parses and statically checks an expression. It rejects unknown fields
// and functions, invalid types, malformed regular expressions, invalid CIDRs,
// and expressions longer than 1024 bytes.
func Parse(expr string) (Expr, error) {
	if len(expr) > maxExpressionLength {
		return nil, fmt.Errorf("expression exceeds %d bytes", maxExpressionLength)
	}
	tokens, err := lex(expr)
	if err != nil {
		return nil, err
	}
	p := &parser{tokens: tokens}
	ast, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if t := p.cur(); t.kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %s at byte %d", tokenDesc(t), t.pos)
	}
	typ, err := typeCheck(ast)
	if err != nil {
		return nil, err
	}
	if typ != KindBool {
		return nil, errors.New("expression must evaluate to a boolean")
	}
	return ast, nil
}

func (p *parser) cur() token {
	return p.tokens[p.pos]
}

func (p *parser) expect(kind tokenKind, what string) (token, error) {
	t := p.cur()
	if t.kind != kind {
		return token{}, fmt.Errorf("expected %s at byte %d", what, t.pos)
	}
	p.pos++
	return t, nil
}

func (p *parser) parseOr() (Expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokOr {
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &BinaryExpr{Op: "||", X: left, Y: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Expr, error) {
	left, err := p.parseComparison()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokAnd {
		p.pos++
		right, err := p.parseComparison()
		if err != nil {
			return nil, err
		}
		left = &BinaryExpr{Op: "&&", X: left, Y: right}
	}
	return left, nil
}

func (p *parser) parseComparison() (Expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	var op string
	switch p.cur().kind {
	case tokEq:
		op = "=="
	case tokNe:
		op = "!="
	case tokLt:
		op = "<"
	case tokLe:
		op = "<="
	case tokGt:
		op = ">"
	case tokGe:
		op = ">="
	default:
		return left, nil
	}
	p.pos++
	right, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	return &BinaryExpr{Op: op, X: left, Y: right}, nil
}

func (p *parser) parseUnary() (Expr, error) {
	if p.cur().kind == tokNot {
		p.pos++
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &UnaryExpr{Op: "!", X: x}, nil
	}
	return p.parsePostfix()
}

func (p *parser) parsePostfix() (Expr, error) {
	x, err := p.parseAtom()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokDot {
		p.pos++
		name, err := p.expect(tokIdent, "method name")
		if err != nil {
			return nil, err
		}
		args, err := p.parseCallArgs()
		if err != nil {
			return nil, err
		}
		x = &MethodExpr{Receiver: x, Method: name.text, Args: args}
	}
	return x, nil
}

func (p *parser) parseCallArgs() ([]Expr, error) {
	if _, err := p.expect(tokLParen, "'('"); err != nil {
		return nil, err
	}
	var args []Expr
	if p.cur().kind == tokRParen {
		p.pos++
		return args, nil
	}
	for {
		arg, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		args = append(args, arg)
		if p.cur().kind == tokComma {
			p.pos++
			continue
		}
		break
	}
	if _, err := p.expect(tokRParen, "')'"); err != nil {
		return nil, err
	}
	return args, nil
}

func (p *parser) parseAtom() (Expr, error) {
	t := p.cur()
	switch t.kind {
	case tokInt:
		p.pos++
		n, err := strconv.Atoi(t.text)
		if err != nil {
			return nil, fmt.Errorf("invalid integer %q at byte %d", t.text, t.pos)
		}
		return &LiteralExpr{Kind: KindInt, Int: n}, nil
	case tokString:
		p.pos++
		return &LiteralExpr{Kind: KindString, Str: t.text}, nil
	case tokIdent:
		switch t.text {
		case "true", "false":
			p.pos++
			return &LiteralExpr{Kind: KindBool, Bool: t.text == "true"}, nil
		case "null":
			p.pos++
			return &LiteralExpr{Kind: KindNull}, nil
		case "req":
			p.pos++
			if _, err := p.expect(tokDot, "'.' after req"); err != nil {
				return nil, err
			}
			field, err := p.expect(tokIdent, "field name")
			if err != nil {
				return nil, err
			}
			return &FieldExpr{Name: field.text}, nil
		default:
			p.pos++
			if p.cur().kind != tokLParen {
				return nil, fmt.Errorf("unexpected identifier %q at byte %d", t.text, t.pos)
			}
			args, err := p.parseCallArgs()
			if err != nil {
				return nil, err
			}
			return &CallExpr{Name: t.text, Args: args}, nil
		}
	case tokLParen:
		p.pos++
		e, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokRParen, "')'"); err != nil {
			return nil, err
		}
		return e, nil
	case tokEOF:
		return nil, fmt.Errorf("unexpected end of expression at byte %d", t.pos)
	default:
		return nil, fmt.Errorf("unexpected token %s at byte %d", tokenDesc(t), t.pos)
	}
}

func kindName(k ValueKind) string {
	switch k {
	case KindNull:
		return "null"
	case KindString:
		return "string"
	case KindInt:
		return "integer"
	case KindBool:
		return "boolean"
	default:
		return "unknown"
	}
}

func typeCheck(e Expr) (ValueKind, error) {
	switch n := e.(type) {
	case *LiteralExpr:
		switch n.Kind {
		case KindNull, KindString, KindInt, KindBool:
			return n.Kind, nil
		default:
			return KindNull, errors.New("invalid literal")
		}
	case *FieldExpr:
		t, ok := fieldTypes[n.Name]
		if !ok {
			return KindNull, fmt.Errorf("unknown field req.%s", n.Name)
		}
		return t, nil
	case *UnaryExpr:
		if n.Op != "!" {
			return KindNull, fmt.Errorf("unknown operator %q", n.Op)
		}
		t, err := typeCheck(n.X)
		if err != nil {
			return KindNull, err
		}
		if t != KindBool {
			return KindNull, fmt.Errorf("operator ! requires a boolean operand, got %s", kindName(t))
		}
		return KindBool, nil
	case *BinaryExpr:
		xt, err := typeCheck(n.X)
		if err != nil {
			return KindNull, err
		}
		yt, err := typeCheck(n.Y)
		if err != nil {
			return KindNull, err
		}
		switch n.Op {
		case "&&", "||":
			if xt != KindBool || yt != KindBool {
				return KindNull, fmt.Errorf("operator %s requires boolean operands, got %s and %s", n.Op, kindName(xt), kindName(yt))
			}
		case "==", "!=":
			if xt != yt && xt != KindNull && yt != KindNull {
				return KindNull, fmt.Errorf("cannot compare %s with %s", kindName(xt), kindName(yt))
			}
		case "<", "<=", ">", ">=":
			if xt != yt || (xt != KindInt && xt != KindString) {
				return KindNull, fmt.Errorf("operator %s requires two integers or two strings, got %s and %s", n.Op, kindName(xt), kindName(yt))
			}
		default:
			return KindNull, fmt.Errorf("unknown operator %q", n.Op)
		}
		return KindBool, nil
	case *CallExpr:
		return typeCheckCall(n)
	case *MethodExpr:
		rt, err := typeCheck(n.Receiver)
		if err != nil {
			return KindNull, err
		}
		if rt != KindString {
			return KindNull, fmt.Errorf("method %s requires a string receiver, got %s", n.Method, kindName(rt))
		}
		if len(n.Args) != 1 {
			return KindNull, fmt.Errorf("method %s requires exactly one argument", n.Method)
		}
		at, err := typeCheck(n.Args[0])
		if err != nil {
			return KindNull, err
		}
		if at != KindString {
			return KindNull, fmt.Errorf("method %s requires a string argument, got %s", n.Method, kindName(at))
		}
		switch n.Method {
		case "contains", "startsWith", "endsWith":
			return KindBool, nil
		case "matches":
			lit, ok := n.Args[0].(*LiteralExpr)
			if !ok || lit.Kind != KindString {
				return KindNull, errors.New("matches requires a string literal pattern")
			}
			if len(lit.Str) > maxRegexLength {
				return KindNull, fmt.Errorf("regular expression exceeds %d bytes", maxRegexLength)
			}
			re, err := regexp.Compile(lit.Str)
			if err != nil {
				return KindNull, fmt.Errorf("invalid regular expression: %w", err)
			}
			n.re = re
			return KindBool, nil
		default:
			return KindNull, fmt.Errorf("unknown method %q", n.Method)
		}
	default:
		return KindNull, errors.New("unknown expression node")
	}
}

func typeCheckCall(n *CallExpr) (ValueKind, error) {
	switch n.Name {
	case "cidr":
		if len(n.Args) != 2 {
			return KindNull, errors.New("cidr requires exactly two arguments")
		}
		at, err := typeCheck(n.Args[0])
		if err != nil {
			return KindNull, err
		}
		if at != KindString {
			return KindNull, fmt.Errorf("cidr requires a string IP argument, got %s", kindName(at))
		}
		lit, ok := n.Args[1].(*LiteralExpr)
		if !ok || lit.Kind != KindString {
			return KindNull, errors.New("cidr prefix must be a string literal")
		}
		prefix, err := netip.ParsePrefix(lit.Str)
		if err != nil {
			return KindNull, fmt.Errorf("invalid CIDR %q: %w", lit.Str, err)
		}
		n.prefix = prefix
		return KindBool, nil
	case "in_list":
		if len(n.Args) != 2 {
			return KindNull, errors.New("in_list requires exactly two arguments")
		}
		at, err := typeCheck(n.Args[0])
		if err != nil {
			return KindNull, err
		}
		if at != KindString {
			return KindNull, fmt.Errorf("in_list requires a string field, got %s", kindName(at))
		}
		lit, ok := n.Args[1].(*LiteralExpr)
		if !ok || lit.Kind != KindString {
			return KindNull, errors.New("in_list list name must be a string literal")
		}
		if lit.Str == "" {
			return KindNull, errors.New("in_list list name must not be empty")
		}
		n.listName = lit.Str
		return KindBool, nil
	default:
		return KindNull, fmt.Errorf("unknown function %q", n.Name)
	}
}

// EvalExpression parses and evaluates expr against req. lists supplies the
// shared lists referenced by in_list. It returns an error for invalid
// expressions, type errors, and missing shared lists.
func EvalExpression(expr string, req Request, lists map[string][]string) (bool, error) {
	ast, err := Parse(expr)
	if err != nil {
		return false, err
	}
	return Eval(ast, req, lists)
}

// Eval evaluates a previously parsed expression. It is safe to call
// concurrently with the same Expr and does not mutate it.
func Eval(expr Expr, req Request, lists map[string][]string) (bool, error) {
	if expr == nil {
		return false, errors.New("nil expression")
	}
	if err := checkLists(expr, lists); err != nil {
		return false, err
	}
	v, err := evalExpr(expr, req, lists)
	if err != nil {
		return false, err
	}
	if v.kind != KindBool {
		return false, errors.New("expression did not evaluate to a boolean")
	}
	return v.b, nil
}

func listNameOf(n *CallExpr) string {
	if n.listName != "" {
		return n.listName
	}
	if n.Name == "in_list" && len(n.Args) == 2 {
		if lit, ok := n.Args[1].(*LiteralExpr); ok && lit.Kind == KindString {
			return lit.Str
		}
	}
	return ""
}

func listRefs(e Expr) ([]string, error) {
	switch n := e.(type) {
	case nil:
		return nil, errors.New("nil expression node")
	case *LiteralExpr, *FieldExpr:
		return nil, nil
	case *UnaryExpr:
		return listRefs(n.X)
	case *BinaryExpr:
		xs, err := listRefs(n.X)
		if err != nil {
			return nil, err
		}
		ys, err := listRefs(n.Y)
		if err != nil {
			return nil, err
		}
		return append(xs, ys...), nil
	case *CallExpr:
		var refs []string
		if n.Name == "in_list" {
			if name := listNameOf(n); name != "" {
				refs = append(refs, name)
			}
		}
		for _, arg := range n.Args {
			as, err := listRefs(arg)
			if err != nil {
				return nil, err
			}
			refs = append(refs, as...)
		}
		return refs, nil
	case *MethodExpr:
		refs, err := listRefs(n.Receiver)
		if err != nil {
			return nil, err
		}
		for _, arg := range n.Args {
			as, err := listRefs(arg)
			if err != nil {
				return nil, err
			}
			refs = append(refs, as...)
		}
		return refs, nil
	default:
		return nil, errors.New("unknown expression node")
	}
}

func checkLists(e Expr, lists map[string][]string) error {
	refs, err := listRefs(e)
	if err != nil {
		return err
	}
	for _, name := range refs {
		if _, ok := lists[name]; !ok {
			return fmt.Errorf("unknown shared list %q", name)
		}
	}
	return nil
}

type evalValue struct {
	kind ValueKind
	str  string
	i    int
	b    bool
}

func evalExpr(e Expr, req Request, lists map[string][]string) (evalValue, error) {
	switch n := e.(type) {
	case *LiteralExpr:
		switch n.Kind {
		case KindNull:
			return evalValue{kind: KindNull}, nil
		case KindString:
			return evalValue{kind: KindString, str: n.Str}, nil
		case KindInt:
			return evalValue{kind: KindInt, i: n.Int}, nil
		case KindBool:
			return evalValue{kind: KindBool, b: n.Bool}, nil
		default:
			return evalValue{}, errors.New("invalid literal")
		}
	case *FieldExpr:
		return fieldValue(req, n.Name)
	case *UnaryExpr:
		if n.Op != "!" {
			return evalValue{}, fmt.Errorf("unknown operator %q", n.Op)
		}
		x, err := evalExpr(n.X, req, lists)
		if err != nil {
			return evalValue{}, err
		}
		if x.kind != KindBool {
			return evalValue{}, fmt.Errorf("operator ! requires a boolean operand, got %s", kindName(x.kind))
		}
		return evalValue{kind: KindBool, b: !x.b}, nil
	case *BinaryExpr:
		return evalBinary(n, req, lists)
	case *CallExpr:
		return evalCall(n, req, lists)
	case *MethodExpr:
		return evalMethod(n, req, lists)
	default:
		return evalValue{}, errors.New("unknown expression node")
	}
}

func fieldValue(req Request, name string) (evalValue, error) {
	str := func(s string) (evalValue, error) {
		return evalValue{kind: KindString, str: s}, nil
	}
	integer := func(i int) (evalValue, error) {
		return evalValue{kind: KindInt, i: i}, nil
	}
	switch name {
	case "site_id":
		return str(req.SiteID)
	case "action":
		return str(req.Action)
	case "hostname":
		return str(req.Hostname)
	case "path":
		return str(req.Path)
	case "method":
		return str(req.Method)
	case "user_agent", "ua":
		return str(req.UserAgent)
	case "browser":
		return str(req.Browser)
	case "os":
		return str(req.OS)
	case "device":
		return str(req.Device)
	case "origin":
		return str(req.Origin)
	case "language":
		return str(req.Language)
	case "country":
		return str(req.Country)
	case "asn":
		return str(req.ASN)
	case "network":
		return str(req.Network)
	case "ip":
		return str(req.IP)
	case "trust_state":
		return str(req.TrustState)
	case "agent_class":
		return str(req.AgentClass)
	case "agent_verified":
		return evalValue{kind: KindBool, b: req.AgentVerified}, nil
	case "risk":
		return integer(req.Risk)
	case "solve_ms":
		return integer(req.SolveMS)
	case "challenges_per_min":
		return integer(req.ChallengesPerMin)
	case "visitor_id":
		return str(req.VisitorID)
	case "time":
		if req.Now.IsZero() {
			return integer(0)
		}
		return integer(int(req.Now.Unix()))
	default:
		return evalValue{}, fmt.Errorf("unknown field req.%s", name)
	}
}

func evalBinary(n *BinaryExpr, req Request, lists map[string][]string) (evalValue, error) {
	x, err := evalExpr(n.X, req, lists)
	if err != nil {
		return evalValue{}, err
	}
	if n.Op == "&&" || n.Op == "||" {
		if x.kind != KindBool {
			return evalValue{}, fmt.Errorf("operator %s requires boolean operands, got %s", n.Op, kindName(x.kind))
		}
		if n.Op == "&&" && !x.b {
			return evalValue{kind: KindBool}, nil
		}
		if n.Op == "||" && x.b {
			return evalValue{kind: KindBool, b: true}, nil
		}
		y, err := evalExpr(n.Y, req, lists)
		if err != nil {
			return evalValue{}, err
		}
		if y.kind != KindBool {
			return evalValue{}, fmt.Errorf("operator %s requires boolean operands, got %s", n.Op, kindName(y.kind))
		}
		return y, nil
	}
	y, err := evalExpr(n.Y, req, lists)
	if err != nil {
		return evalValue{}, err
	}
	switch n.Op {
	case "==", "!=":
		eq, err := valuesEqual(x, y)
		if err != nil {
			return evalValue{}, err
		}
		if n.Op == "!=" {
			eq = !eq
		}
		return evalValue{kind: KindBool, b: eq}, nil
	case "<", "<=", ">", ">=":
		cmp, err := compareValues(x, y)
		if err != nil {
			return evalValue{}, err
		}
		var b bool
		switch n.Op {
		case "<":
			b = cmp < 0
		case "<=":
			b = cmp <= 0
		case ">":
			b = cmp > 0
		case ">=":
			b = cmp >= 0
		}
		return evalValue{kind: KindBool, b: b}, nil
	default:
		return evalValue{}, fmt.Errorf("unknown operator %q", n.Op)
	}
}

func valuesEqual(x, y evalValue) (bool, error) {
	if x.kind == KindNull || y.kind == KindNull {
		return x.kind == KindNull && y.kind == KindNull, nil
	}
	if x.kind != y.kind {
		return false, fmt.Errorf("cannot compare %s with %s", kindName(x.kind), kindName(y.kind))
	}
	switch x.kind {
	case KindString:
		return x.str == y.str, nil
	case KindInt:
		return x.i == y.i, nil
	case KindBool:
		return x.b == y.b, nil
	default:
		return false, errors.New("invalid value kind")
	}
}

func compareValues(x, y evalValue) (int, error) {
	if x.kind != y.kind || (x.kind != KindInt && x.kind != KindString) {
		return 0, fmt.Errorf("cannot order %s and %s", kindName(x.kind), kindName(y.kind))
	}
	if x.kind == KindInt {
		switch {
		case x.i < y.i:
			return -1, nil
		case x.i > y.i:
			return 1, nil
		default:
			return 0, nil
		}
	}
	return strings.Compare(x.str, y.str), nil
}

func evalCall(n *CallExpr, req Request, lists map[string][]string) (evalValue, error) {
	switch n.Name {
	case "cidr":
		if len(n.Args) != 2 {
			return evalValue{}, errors.New("cidr requires exactly two arguments")
		}
		ip, err := evalExpr(n.Args[0], req, lists)
		if err != nil {
			return evalValue{}, err
		}
		if ip.kind != KindString {
			return evalValue{}, fmt.Errorf("cidr requires a string IP argument, got %s", kindName(ip.kind))
		}
		prefix := n.prefix
		if !prefix.IsValid() {
			lit, ok := n.Args[1].(*LiteralExpr)
			if !ok || lit.Kind != KindString {
				return evalValue{}, errors.New("cidr prefix must be a string literal")
			}
			prefix, err = netip.ParsePrefix(lit.Str)
			if err != nil {
				return evalValue{}, fmt.Errorf("invalid CIDR %q: %w", lit.Str, err)
			}
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(ip.str))
		if err != nil {
			return evalValue{kind: KindBool}, nil
		}
		if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
		addr = addr.Unmap()
		return evalValue{kind: KindBool, b: unmapPrefix(prefix).Contains(addr)}, nil
	case "in_list":
		if len(n.Args) != 2 {
			return evalValue{}, errors.New("in_list requires exactly two arguments")
		}
		val, err := evalExpr(n.Args[0], req, lists)
		if err != nil {
			return evalValue{}, err
		}
		if val.kind != KindString {
			return evalValue{}, fmt.Errorf("in_list requires a string field, got %s", kindName(val.kind))
		}
		name := listNameOf(n)
		if name == "" {
			return evalValue{}, errors.New("in_list list name must be a non-empty string literal")
		}
		entries, ok := lists[name]
		if !ok {
			return evalValue{}, fmt.Errorf("unknown shared list %q", name)
		}
		field := ""
		if f, ok := n.Args[0].(*FieldExpr); ok {
			field = f.Name
		}
		return evalValue{kind: KindBool, b: matchList(field, val.str, entries)}, nil
	default:
		return evalValue{}, fmt.Errorf("unknown function %q", n.Name)
	}
}

func evalMethod(n *MethodExpr, req Request, lists map[string][]string) (evalValue, error) {
	recv, err := evalExpr(n.Receiver, req, lists)
	if err != nil {
		return evalValue{}, err
	}
	if recv.kind != KindString {
		return evalValue{}, fmt.Errorf("method %s requires a string receiver, got %s", n.Method, kindName(recv.kind))
	}
	if len(n.Args) != 1 {
		return evalValue{}, fmt.Errorf("method %s requires exactly one argument", n.Method)
	}
	arg, err := evalExpr(n.Args[0], req, lists)
	if err != nil {
		return evalValue{}, err
	}
	if arg.kind != KindString {
		return evalValue{}, fmt.Errorf("method %s requires a string argument, got %s", n.Method, kindName(arg.kind))
	}
	var b bool
	switch n.Method {
	case "contains":
		b = strings.Contains(recv.str, arg.str)
	case "startsWith":
		b = strings.HasPrefix(recv.str, arg.str)
	case "endsWith":
		b = strings.HasSuffix(recv.str, arg.str)
	case "matches":
		re := n.re
		if re == nil {
			if len(arg.str) > maxRegexLength {
				return evalValue{}, fmt.Errorf("regular expression exceeds %d bytes", maxRegexLength)
			}
			re, err = regexp.Compile(arg.str)
			if err != nil {
				return evalValue{}, fmt.Errorf("invalid regular expression: %w", err)
			}
		}
		b = re.MatchString(recv.str)
	default:
		return evalValue{}, fmt.Errorf("unknown method %q", n.Method)
	}
	return evalValue{kind: KindBool, b: b}, nil
}

func unmapPrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		slice := addr.AsSlice()
		if v4, ok := netip.AddrFromSlice(slice[len(slice)-4:]); ok {
			return netip.PrefixFrom(v4.Unmap(), p.Bits()-96)
		}
	}
	return p
}

func matchList(field, value string, entries []string) bool {
	if uaFields[field] {
		lower := strings.ToLower(value)
		for _, entry := range entries {
			if entry == "" {
				continue
			}
			if strings.Contains(lower, strings.ToLower(entry)) {
				return true
			}
		}
		return false
	}
	if field == "ip" {
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		valid := err == nil
		if valid {
			if addr.Zone() != "" {
				addr = addr.WithZone("")
			}
			addr = addr.Unmap()
		}
		for _, raw := range entries {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				continue
			}
			if prefix, perr := netip.ParsePrefix(entry); perr == nil {
				if valid && unmapPrefix(prefix).Contains(addr) {
					return true
				}
				continue
			}
			if want, aerr := netip.ParseAddr(entry); aerr == nil {
				if want.Zone() != "" {
					want = want.WithZone("")
				}
				if valid && want.Unmap() == addr {
					return true
				}
				continue
			}
			if value == raw || value == entry {
				return true
			}
		}
		return false
	}
	for _, entry := range entries {
		if value == entry {
			return true
		}
	}
	return false
}
