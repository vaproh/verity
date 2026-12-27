package policy

import "testing"

func FuzzParseAndEval(f *testing.F) {
	seeds := []string{
		"",
		"true",
		"false",
		"!false && true",
		`req.risk >= 70`,
		`req.user_agent.contains("bot")`,
		`req.user_agent.matches("(?i)chrome/[0-9]+")`,
		`cidr(req.ip, "10.0.0.0/8")`,
		`in_list(req.ua, "x")`,
		`(req.agent_class == "search_engine" || req.agent_class == "ai_search") && !req.agent_verified`,
		`req.agent_verified == false && req.risk < 50`,
		`"unterminated`,
		`req.risk ==`,
		`req.nope == 1`,
		`in_list(req.ua, "missing")`,
		`req.user_agent.matches("(")`,
		`cidr(req.ip, "not-a-cidr")`,
		`\x00\xff`,
		`req.risk > -1`,
		`true & false`,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		req := sampleRequest()
		lists := map[string][]string{"x": {"bot", "10.0.0.0/8"}}
		ast, err := Parse(expr)
		if err != nil {
			if ast != nil {
				t.Fatalf("Parse returned non-nil AST with error %v", err)
			}
			// EvalExpression must report an error too, never panic or succeed.
			if ok, evalErr := EvalExpression(expr, req, lists); evalErr == nil || ok {
				t.Fatalf("EvalExpression(%q) = (%v, %v) after Parse error %v", expr, ok, evalErr, err)
			}
			return
		}
		if _, err := Eval(ast, req, lists); err != nil {
			// Runtime errors (for example a missing shared list) are reported,
			// but must not panic.
			_ = err
		}
		if _, err := EvalExpression(expr, req, lists); err != nil {
			_ = err
		}
	})
}
