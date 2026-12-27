package policy

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleRequest() Request {
	return Request{
		SiteID:           "site-1",
		Action:           "login",
		Hostname:         "example.com",
		Path:             "/account/login",
		Method:           "POST",
		UserAgent:        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
		Browser:          "Chrome",
		OS:               "Linux",
		Device:           "desktop",
		Origin:           "https://example.com",
		Language:         "en-US",
		Country:          "DE",
		ASN:              "64512",
		Network:          "datacenter",
		IP:               "10.1.2.3",
		TrustState:       "new",
		AgentClass:       "human",
		AgentVerified:    false,
		Risk:             12,
		SolveMS:          850,
		ChallengesPerMin: 2,
		VisitorID:        "visitor-42",
		Now:              time.Unix(1700000000, 0),
	}
}

func testLists() map[string][]string {
	return map[string][]string{
		"crawlers":    {"Googlebot", "bingbot", "curl/", "Chrome"},
		"countries":   {"DE", "FR"},
		"blocked_ips": {"203.0.113.0/24", "198.51.100.7", "10.0.0.0/8", "2001:db8::/32"},
		"classes":     {"ai_training", "scanner"},
		"asns":        {"64512"},
		"devices":     {"mobile"},
		"raw_ips":     {"not-an-ip"},
	}
}

func TestEvalExpressionFieldsAndOperators(t *testing.T) {
	req := sampleRequest()
	lists := testLists()
	tests := []struct {
		name string
		expr string
		req  *Request
		want bool
	}{
		{name: "site_id", expr: `req.site_id == "site-1"`, want: true},
		{name: "action", expr: `req.action == "login"`, want: true},
		{name: "hostname", expr: `req.hostname == "example.com"`, want: true},
		{name: "path", expr: `req.path == "/account/login"`, want: true},
		{name: "method", expr: `req.method == "POST"`, want: true},
		{name: "user_agent", expr: `req.user_agent.contains("Chrome/131")`, want: true},
		{name: "ua_alias", expr: `req.ua.endsWith("Safari/537.36")`, want: true},
		{name: "browser", expr: `req.browser == "Chrome"`, want: true},
		{name: "os", expr: `req.os == "Linux"`, want: true},
		{name: "device", expr: `req.device == "desktop"`, want: true},
		{name: "origin", expr: `req.origin.startsWith("https://")`, want: true},
		{name: "language", expr: `req.language == "en-US"`, want: true},
		{name: "country", expr: `req.country == "DE"`, want: true},
		{name: "asn", expr: `req.asn == "64512"`, want: true},
		{name: "network", expr: `req.network == "datacenter"`, want: true},
		{name: "ip", expr: `req.ip == "10.1.2.3"`, want: true},
		{name: "trust_state", expr: `req.trust_state == "new"`, want: true},
		{name: "agent_class", expr: `req.agent_class == "human"`, want: true},
		{name: "agent_verified_false", expr: `req.agent_verified == false`, want: true},
		{name: "agent_verified_negated", expr: `!req.agent_verified`, want: true},
		{name: "risk", expr: `req.risk > 10 && req.risk < 13`, want: true},
		{name: "solve_ms", expr: `req.solve_ms >= 850`, want: true},
		{name: "challenges_per_min", expr: `req.challenges_per_min == 2`, want: true},
		{name: "visitor_id", expr: `req.visitor_id == "visitor-42"`, want: true},
		{name: "time", expr: `req.time == 1700000000`, want: true},
		{name: "time_zero_now", expr: `req.time == 0`, req: &Request{}, want: true},
		{name: "null_eq_null", expr: `null == null`, want: true},
		{name: "null_ne_value", expr: `req.path != null`, want: true},
		{name: "value_eq_null", expr: `req.path == null`, want: false},
		{name: "int_ne", expr: `req.risk != 12`, want: false},
		{name: "bool_eq", expr: `req.agent_verified == !true`, want: true},
		{name: "string_lt", expr: `"a" < "b"`, want: true},
		{name: "string_le_equal", expr: `"b" <= "b"`, want: true},
		{name: "string_gt", expr: `"b" > "a"`, want: true},
		{name: "string_ge", expr: `"a" >= "b"`, want: false},
		{name: "string_lexicographic", expr: `"10" < "2"`, want: true},
		{name: "int_order", expr: `10 >= 10 && 9 < 10 && 9 <= 9 && 11 > 10`, want: true},
		{name: "and_or_precedence", expr: `true || false && false`, want: true},
		{name: "parens_override", expr: `(true || false) && false`, want: false},
		{name: "not_precedence", expr: `!false && true`, want: true},
		{name: "not_parens", expr: `!(false && true)`, want: true},
		{name: "double_not", expr: `!!true`, want: true},
		{name: "comparison_grouped", expr: `(1 < 2) == true`, want: true},
		{name: "or_combined", expr: `req.risk < 5 || req.risk == 12 && req.agent_class == "human"`, want: true},
		{name: "method_contains", expr: `req.user_agent.contains("Mozilla/5.0")`, want: true},
		{name: "method_starts_with", expr: `req.user_agent.startsWith("Mozilla/5.0")`, want: true},
		{name: "method_ends_with", expr: `req.user_agent.endsWith("Safari/537.36")`, want: true},
		{name: "method_case_sensitive", expr: `req.user_agent.contains("chrome/131")`, want: false},
		{name: "method_literal_receiver", expr: `"hello world".contains("lo wo")`, want: true},
		{name: "regex", expr: `req.user_agent.matches("Chrome/[0-9]+")`, want: true},
		{name: "regex_inline_flag", expr: `req.user_agent.matches("(?i)chrome/[0-9]+")`, want: true},
		{name: "regex_no_match", expr: `req.user_agent.matches("^curl/")`, want: false},
		{name: "single_quotes", expr: `'hello' == "hello"`, want: true},
		{name: "escaped_quotes", expr: `'it\'s' == "it's"`, want: true},
		{name: "escapes", expr: `"\n\t" == '\n\t'`, want: true},
		{name: "backslash_escape", expr: `"a\\b".contains("\\")`, want: true},
		{name: "cidr_match", expr: `cidr(req.ip, "10.0.0.0/8")`, want: true},
		{name: "cidr_miss", expr: `cidr(req.ip, "10.2.0.0/16")`, want: false},
		{name: "cidr_exact_prefix", expr: `cidr(req.ip, "10.1.2.0/24")`, want: true},
		{name: "cidr_non_ip_field", expr: `cidr(req.country, "10.0.0.0/8")`, want: false},
		{name: "in_list_ua_substring", expr: `in_list(req.user_agent, "crawlers")`, want: true},
		{name: "in_list_ua_alias", expr: `in_list(req.ua, "crawlers")`, want: true},
		{name: "in_list_ua_case_insensitive", expr: `in_list(req.ua, "crawlers")`, req: withUA("googlebot/2.1"), want: true},
		{name: "in_list_cookie_substring", expr: `in_list(req.ua, "crawlers")`, req: withUA("CURL/8.0"), want: true},
		{name: "in_list_miss", expr: `in_list(req.ua, "crawlers")`, req: withUA("something-else"), want: false},
		{name: "in_list_device", expr: `in_list(req.device, "devices")`, req: withDevice("mobile"), want: true},
		{name: "in_list_country_exact", expr: `in_list(req.country, "countries")`, want: true},
		{name: "in_list_country_case_sensitive", expr: `in_list(req.country, "countries")`, req: withCountry("de"), want: false},
		{name: "in_list_class", expr: `in_list(req.agent_class, "classes")`, req: withClass("ai_training"), want: true},
		{name: "in_list_asn", expr: `in_list(req.asn, "asns")`, want: true},
		{name: "in_list_ip_prefix", expr: `in_list(req.ip, "blocked_ips")`, want: true},
		{name: "in_list_ip_exact", expr: `in_list(req.ip, "blocked_ips")`, req: withIP("198.51.100.7"), want: true},
		{name: "in_list_ip_miss", expr: `in_list(req.ip, "blocked_ips")`, req: withIP("198.51.100.8"), want: false},
		{name: "in_list_ip_string_fallback", expr: `in_list(req.ip, "raw_ips")`, req: withIP("not-an-ip"), want: true},
		{name: "in_list_or", expr: `in_list(req.user_agent, "crawlers") || req.risk < 20`, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			if tc.req != nil {
				r = *tc.req
			}
			got, err := EvalExpression(tc.expr, r, lists)
			if err != nil {
				t.Fatalf("EvalExpression(%q) error: %v", tc.expr, err)
			}
			if got != tc.want {
				t.Fatalf("EvalExpression(%q) = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}

func withUA(ua string) *Request {
	r := sampleRequest()
	r.UserAgent = ua
	return &r
}

func withDevice(device string) *Request {
	r := sampleRequest()
	r.Device = device
	return &r
}

func withCountry(country string) *Request {
	r := sampleRequest()
	r.Country = country
	return &r
}

func withClass(class string) *Request {
	r := sampleRequest()
	r.AgentClass = class
	return &r
}

func withIP(ip string) *Request {
	r := sampleRequest()
	r.IP = ip
	return &r
}

func TestCIDRAddressFamilies(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		expr string
		want bool
	}{
		{name: "ipv4 in", ip: "192.168.1.9", expr: `cidr(req.ip, "192.168.0.0/16")`, want: true},
		{name: "ipv4 out", ip: "192.169.1.9", expr: `cidr(req.ip, "192.168.0.0/16")`, want: false},
		{name: "ipv4 host bits", ip: "10.1.2.3", expr: `cidr(req.ip, "10.1.2.3/8")`, want: true},
		{name: "ipv6 in", ip: "2001:db8:abcd::1", expr: `cidr(req.ip, "2001:db8::/32")`, want: true},
		{name: "ipv6 out", ip: "2001:db9::1", expr: `cidr(req.ip, "2001:db8::/32")`, want: false},
		{name: "ipv6 against ipv4", ip: "2001:db8::1", expr: `cidr(req.ip, "10.0.0.0/8")`, want: false},
		{name: "mapped ipv4", ip: "::ffff:10.1.2.3", expr: `cidr(req.ip, "10.0.0.0/8")`, want: true},
		{name: "mapped ipv4 miss", ip: "::ffff:192.0.2.1", expr: `cidr(req.ip, "10.0.0.0/8")`, want: false},
		{name: "mapped prefix", ip: "10.1.2.3", expr: `cidr(req.ip, "::ffff:10.0.0.0/104")`, want: true},
		{name: "invalid ip", ip: "not-an-ip", expr: `cidr(req.ip, "10.0.0.0/8")`, want: false},
		{name: "empty ip", ip: "", expr: `cidr(req.ip, "10.0.0.0/8")`, want: false},
		{name: "ip with spaces", ip: " 10.1.2.3 ", expr: `cidr(req.ip, "10.0.0.0/8")`, want: true},
		{name: "ip with port", ip: "10.1.2.3:8080", expr: `cidr(req.ip, "10.0.0.0/8")`, want: false},
		{name: "zero prefix v4", ip: "203.0.113.5", expr: `cidr(req.ip, "0.0.0.0/0")`, want: true},
		{name: "zero prefix v6", ip: "2001:db8::1", expr: `cidr(req.ip, "::/0")`, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleRequest()
			r.IP = tc.ip
			got, err := EvalExpression(tc.expr, r, nil)
			if err != nil {
				t.Fatalf("EvalExpression(%q) error: %v", tc.expr, err)
			}
			if got != tc.want {
				t.Fatalf("EvalExpression(%q) with IP %q = %v, want %v", tc.expr, tc.ip, got, tc.want)
			}
		})
	}
}

func TestInListSharedListMatching(t *testing.T) {
	lists := map[string][]string{
		"ua":    {"Curl/", "python-requests", "HeadlessChrome"},
		"ip":    {"192.0.2.0/24", "2001:db8::/32", "198.51.100.7"},
		"exact": {"DE", "Chrome"},
	}
	base := sampleRequest()
	tests := []struct {
		name string
		req  Request
		expr string
		want bool
	}{
		{name: "ua case insensitive", req: Request{UserAgent: "CURL/8.2.1"}, expr: `in_list(req.user_agent, "ua")`, want: true},
		{name: "ua alias case insensitive", req: Request{UserAgent: "Mozilla Python-Requests/2.31"}, expr: `in_list(req.ua, "ua")`, want: true},
		{name: "ua miss", req: Request{UserAgent: "Mozilla/5.0 Firefox"}, expr: `in_list(req.user_agent, "ua")`, want: false},
		{name: "browser uses substring", req: Request{Browser: "HeadlessChrome"}, expr: `in_list(req.browser, "ua")`, want: true},
		{name: "os uses substring", req: Request{OS: "python-requests-os"}, expr: `in_list(req.os, "ua")`, want: true},
		{name: "ip v4 cidr", req: Request{IP: "192.0.2.44"}, expr: `in_list(req.ip, "ip")`, want: true},
		{name: "ip v4 cidr miss", req: Request{IP: "192.0.3.44"}, expr: `in_list(req.ip, "ip")`, want: false},
		{name: "ip v6 cidr", req: Request{IP: "2001:db8::dead"}, expr: `in_list(req.ip, "ip")`, want: true},
		{name: "ip exact", req: Request{IP: "198.51.100.7"}, expr: `in_list(req.ip, "ip")`, want: true},
		{name: "ip mapped", req: Request{IP: "::ffff:192.0.2.9"}, expr: `in_list(req.ip, "ip")`, want: true},
		{name: "ip invalid", req: Request{IP: "garbage"}, expr: `in_list(req.ip, "ip")`, want: false},
		{name: "exact country", req: Request{Country: "DE"}, expr: `in_list(req.country, "exact")`, want: true},
		{name: "exact country lower", req: Request{Country: "de"}, expr: `in_list(req.country, "exact")`, want: false},
		{name: "exact browser is ua field", req: Request{Browser: "HeadlessChrome"}, expr: `in_list(req.browser, "exact")`, want: true},
		{name: "path exact no substring", req: Request{Path: "/Chrome"}, expr: `in_list(req.path, "exact")`, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EvalExpression(tc.expr, tc.req, lists)
			if err != nil {
				t.Fatalf("EvalExpression(%q) error: %v", tc.expr, err)
			}
			if got != tc.want {
				t.Fatalf("EvalExpression(%q) = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
	// A shared list entry that exactly equals a non-UA field value matches.
	got, err := EvalExpression(`in_list(req.path, "exact")`, Request{Path: "/Chrome"}, map[string][]string{"exact": {"/Chrome"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got {
		t.Fatal("expected exact path match")
	}
	// Empty entries from an unvalidated list must not match UA substrings.
	got, err = EvalExpression(`in_list(req.user_agent, "ua")`, base, map[string][]string{"ua": {""}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got {
		t.Fatal("empty list entry must not match")
	}
}

func TestEvalExpressionErrors(t *testing.T) {
	longRegex := strings.Repeat("a", maxRegexLength+1)
	longExpr := strings.Repeat("true || ", 200)
	tests := []struct {
		name       string
		expr       string
		lists      map[string][]string
		wantSubstr string
	}{
		{name: "empty", expr: "", wantSubstr: "unexpected end"},
		{name: "whitespace", expr: "   \t ", wantSubstr: "unexpected end"},
		{name: "req_no_field", expr: "req", wantSubstr: "'.' after req"},
		{name: "req_dot_eof", expr: "req.", wantSubstr: "field name"},
		{name: "unknown_field", expr: `req.nope == 1`, wantSubstr: "unknown field req.nope"},
		{name: "header_field_unsupported", expr: `req.headers == "x"`, wantSubstr: "unknown field req.headers"},
		{name: "non_bool_string", expr: `"x"`, wantSubstr: "boolean"},
		{name: "non_bool_int", expr: `123`, wantSubstr: "boolean"},
		{name: "non_bool_field", expr: `req.user_agent`, wantSubstr: "boolean"},
		{name: "missing_rhs", expr: `true && `, wantSubstr: "unexpected end"},
		{name: "trailing_token", expr: `true false`, wantSubstr: "unexpected token"},
		{name: "missing_paren", expr: `(true`, wantSubstr: "expected ')'"},
		{name: "extra_paren", expr: `true)`, wantSubstr: "unexpected token"},
		{name: "empty_parens", expr: `()`, wantSubstr: "unexpected token"},
		{name: "int_string_eq", expr: `req.risk == "1"`, wantSubstr: "cannot compare"},
		{name: "int_string_order", expr: `req.risk < "1"`, wantSubstr: "requires two integers or two strings"},
		{name: "bool_order", expr: `req.agent_verified < true`, wantSubstr: "requires two integers or two strings"},
		{name: "bool_int_eq", expr: `true == 1`, wantSubstr: "cannot compare"},
		{name: "null_order", expr: `null < 1`, wantSubstr: "requires two integers or two strings"},
		{name: "not_int", expr: `!req.risk`, wantSubstr: "requires a boolean operand"},
		{name: "and_int", expr: `true && req.risk`, wantSubstr: "requires boolean operands"},
		{name: "or_string", expr: `req.path || true`, wantSubstr: "requires boolean operands"},
		{name: "chained_comparison", expr: `req.risk == 1 == 1`, wantSubstr: "unexpected token"},
		{name: "chained_order", expr: `1 < 2 < 3`, wantSubstr: "unexpected token"},
		{name: "unknown_method", expr: `req.user_agent.foo("x")`, wantSubstr: "unknown method"},
		{name: "method_missing_paren", expr: `req.user_agent.contains`, wantSubstr: "expected '('"},
		{name: "method_wrong_arg_type", expr: `req.user_agent.contains(1)`, wantSubstr: "string argument"},
		{name: "method_wrong_receiver", expr: `req.risk.contains("x")`, wantSubstr: "string receiver"},
		{name: "method_too_many_args", expr: `req.user_agent.contains("a", "b")`, wantSubstr: "exactly one argument"},
		{name: "method_no_args", expr: `req.user_agent.startsWith()`, wantSubstr: "exactly one argument"},
		{name: "regex_invalid", expr: `req.user_agent.matches("(")`, wantSubstr: "invalid regular expression"},
		{name: "regex_not_literal", expr: `req.user_agent.matches(req.path)`, wantSubstr: "string literal pattern"},
		{name: "regex_too_long", expr: `req.user_agent.matches("` + longRegex + `")`, wantSubstr: "exceeds"},
		{name: "cidr_bad_prefix", expr: `cidr(req.ip, "10.0.0.0/33")`, wantSubstr: "invalid CIDR"},
		{name: "cidr_not_prefix", expr: `cidr(req.ip, "10.0.0.1")`, wantSubstr: "invalid CIDR"},
		{name: "cidr_non_literal", expr: `cidr(req.ip, req.path)`, wantSubstr: "string literal"},
		{name: "cidr_wrong_arg_type", expr: `cidr(req.risk, "10.0.0.0/8")`, wantSubstr: "string IP argument"},
		{name: "cidr_missing_arg", expr: `cidr(req.ip)`, wantSubstr: "exactly two arguments"},
		{name: "in_list_missing_list", expr: `in_list(req.ip, "missing")`, lists: map[string][]string{}, wantSubstr: `unknown shared list "missing"`},
		{name: "in_list_missing_list_nil", expr: `in_list(req.ip, "missing")`, wantSubstr: `unknown shared list "missing"`},
		{name: "in_list_missing_list_short_circuit", expr: `false && in_list(req.ip, "missing")`, wantSubstr: `unknown shared list "missing"`},
		{name: "in_list_wrong_arg_type", expr: `in_list(req.risk, "x")`, wantSubstr: "requires a string field"},
		{name: "in_list_non_literal", expr: `in_list(req.ip, req.path)`, wantSubstr: "string literal"},
		{name: "in_list_empty_name", expr: `in_list(req.ip, "")`, wantSubstr: "must not be empty"},
		{name: "in_list_too_many_args", expr: `in_list(req.ip, "x", "y")`, wantSubstr: "exactly two arguments"},
		{name: "unknown_function", expr: `unknown(req.ip)`, wantSubstr: "unknown function"},
		{name: "contains_as_function", expr: `contains(req.user_agent, "x")`, wantSubstr: "unknown function"},
		{name: "unterminated_string", expr: `req.path == "abc`, wantSubstr: "unterminated"},
		{name: "unterminated_single_quote", expr: `req.path == 'abc`, wantSubstr: "unterminated"},
		{name: "raw_newline_in_string", expr: "req.path == \"a\nb\"", wantSubstr: "unterminated"},
		{name: "bad_escape", expr: `req.path == "a\qb"`, wantSubstr: "unknown escape"},
		{name: "trailing_backslash", expr: `req.path == "abc\`, wantSubstr: "unterminated escape"},
		{name: "single_amp", expr: `true & false`, wantSubstr: "unexpected character"},
		{name: "single_pipe", expr: `true | false`, wantSubstr: "unexpected character"},
		{name: "single_equals", expr: `req.risk = 1`, wantSubstr: "unexpected character"},
		{name: "minus_sign", expr: `req.risk > -1`, wantSubstr: "unexpected character"},
		{name: "unexpected_char", expr: `req.risk @ 1`, wantSubstr: "unexpected character"},
		{name: "div_operator", expr: `req.risk / 2 == 1`, wantSubstr: "unexpected character"},
		{name: "unknown_identifier", expr: `foo == true`, wantSubstr: "unexpected identifier"},
		{name: "integer_overflow", expr: `999999999999999999999999999999 == 1`, wantSubstr: "invalid integer"},
		{name: "expression_too_long", expr: longExpr, wantSubstr: "exceeds 1024"},
		{name: "comma_outside_call", expr: `true, false`, wantSubstr: "unexpected token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EvalExpression(tc.expr, sampleRequest(), tc.lists)
			if err == nil {
				t.Fatalf("EvalExpression(%q) = %v, want error containing %q", tc.expr, got, tc.wantSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("EvalExpression(%q) error = %q, want substring %q", tc.expr, err.Error(), tc.wantSubstr)
			}
			if got {
				t.Fatalf("EvalExpression(%q) returned true alongside error", tc.expr)
			}
		})
	}
}

func TestParseExposesAST(t *testing.T) {
	ast, err := Parse(`req.risk >= 10 && req.user_agent.contains("bot")`)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	root, ok := ast.(*BinaryExpr)
	if !ok || root.Op != "&&" {
		t.Fatalf("root = %#v, want && BinaryExpr", ast)
	}
	left, ok := root.X.(*BinaryExpr)
	if !ok || left.Op != ">=" {
		t.Fatalf("left = %#v, want >= BinaryExpr", root.X)
	}
	f, ok := left.X.(*FieldExpr)
	if !ok || f.Name != "risk" {
		t.Fatalf("field = %#v, want req.risk FieldExpr", left.X)
	}
	lit, ok := left.Y.(*LiteralExpr)
	if !ok || lit.Kind != KindInt || lit.Int != 10 {
		t.Fatalf("literal = %#v, want int 10", left.Y)
	}
	method, ok := root.Y.(*MethodExpr)
	if !ok || method.Method != "contains" {
		t.Fatalf("right = %#v, want contains MethodExpr", root.Y)
	}
	if _, ok := method.Receiver.(*FieldExpr); !ok {
		t.Fatalf("method receiver = %#v, want FieldExpr", method.Receiver)
	}

	call, err := Parse(`in_list(req.ua, "list") && cidr(req.ip, "10.0.0.0/8")`)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	root2, ok := call.(*BinaryExpr)
	if !ok || root2.Op != "&&" {
		t.Fatalf("root = %#v, want && BinaryExpr", call)
	}
	if c, ok := root2.X.(*CallExpr); !ok || c.Name != "in_list" {
		t.Fatalf("left = %#v, want in_list CallExpr", root2.X)
	}
	if c, ok := root2.Y.(*CallExpr); !ok || c.Name != "cidr" {
		t.Fatalf("right = %#v, want cidr CallExpr", root2.Y)
	}

	if _, err := Parse(`true && `); err == nil {
		t.Fatal("Parse of malformed expression succeeded")
	}
	if _, err := Parse(strings.Repeat("true || ", 200)); err == nil {
		t.Fatal("Parse of overlong expression succeeded")
	}
}

func TestEvalParsedASTConcurrently(t *testing.T) {
	ast, err := Parse(`req.user_agent.matches("Chrome/[0-9]+") && cidr(req.ip, "10.0.0.0/8") && in_list(req.ua, "crawlers")`)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	req := sampleRequest()
	lists := map[string][]string{"crawlers": {"chrome"}}
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ok, err := Eval(ast, req, lists)
				if err != nil {
					errs <- err
					return
				}
				if !ok {
					errs <- errNotTrue
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Eval error: %v", err)
	}
}

func TestEvalMalformedAST(t *testing.T) {
	req := sampleRequest()
	tests := []struct {
		name string
		expr Expr
	}{
		{name: "nil", expr: nil},
		{name: "non_bool_literal", expr: &LiteralExpr{Kind: KindInt, Int: 1}},
		{name: "bad_literal_kind", expr: &LiteralExpr{Kind: ValueKind(99)}},
		{name: "unknown_field", expr: &FieldExpr{Name: "nope"}},
		{name: "nil_unary", expr: &UnaryExpr{Op: "!", X: nil}},
		{name: "type_mismatch_binary", expr: &BinaryExpr{Op: "==", X: &LiteralExpr{Kind: KindBool, Bool: true}, Y: &LiteralExpr{Kind: KindInt, Int: 1}}},
		{name: "order_mismatch", expr: &BinaryExpr{Op: "<", X: &LiteralExpr{Kind: KindBool, Bool: true}, Y: &LiteralExpr{Kind: KindBool, Bool: false}}},
		{name: "unknown_binary_op", expr: &BinaryExpr{Op: "+", X: &LiteralExpr{Kind: KindBool}, Y: &LiteralExpr{Kind: KindBool}}},
		{name: "bad_regex", expr: &MethodExpr{Receiver: &LiteralExpr{Kind: KindString, Str: "a"}, Method: "matches", Args: []Expr{&LiteralExpr{Kind: KindString, Str: "("}}}},
		{name: "unknown_method", expr: &MethodExpr{Receiver: &LiteralExpr{Kind: KindString, Str: "a"}, Method: "nope", Args: []Expr{&LiteralExpr{Kind: KindString, Str: "a"}}}},
		{name: "bad_cidr", expr: &CallExpr{Name: "cidr", Args: []Expr{&LiteralExpr{Kind: KindString, Str: "10.0.0.1"}, &LiteralExpr{Kind: KindString, Str: "bogus"}}}},
		{name: "unknown_call", expr: &CallExpr{Name: "nope"}},
		{name: "nil_child_call", expr: &CallExpr{Name: "cidr", Args: []Expr{nil, &LiteralExpr{Kind: KindString, Str: "10.0.0.0/8"}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Eval(tc.expr, req, nil); err == nil {
				t.Fatalf("Eval(%#v) succeeded, want error", tc.expr)
			}
		})
	}
}

var errNotTrue = &evalTestError{"expected true"}

type evalTestError struct{ msg string }

func (e *evalTestError) Error() string { return e.msg }
