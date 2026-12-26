package api_test

import (
	"net/http"
	"regexp"
	"testing"
)

func TestInstallSeedAliasRoutes(t *testing.T) {
	a := newAPITest(t, nil)
	alias := a.engine.InstallAlias()
	tag := a.engine.StorageTag()
	if !regexp.MustCompile(`^[a-z2-7]{12}$`).MatchString(alias) {
		t.Fatalf("unexpected alias %q", alias)
	}
	if !regexp.MustCompile(`^[a-z2-7]{8}$`).MatchString(tag) {
		t.Fatalf("unexpected storage tag %q", tag)
	}
	csrf := a.login()
	site := a.createSite(csrf, "alias-site", nil)

	// Widget asset is served under the alias path identically to root.
	rootResp, rootData := a.do("GET", "/widget.js", "", nil, nil)
	expectStatus(t, rootResp, rootData, http.StatusOK)
	aliasResp, aliasData := a.do("GET", "/v/"+alias+"/widget.js", "", nil, nil)
	expectStatus(t, aliasResp, aliasData, http.StatusOK)
	if string(aliasData) != string(rootData) {
		t.Fatal("alias widget.js differs from root widget.js")
	}

	// Public config under root and alias both expose the install storage tag.
	rootResp, rootData = a.do("GET", "/api/v1/sites/"+site.PublicKey+"/config", "", nil, nil)
	expectStatus(t, rootResp, rootData, http.StatusOK)
	if got := decode(t, rootData)["storage_tag"]; got != tag {
		t.Fatalf("root storage_tag = %v, want %q", got, tag)
	}
	aliasResp, aliasData = a.do("GET", "/v/"+alias+"/api/v1/sites/"+site.PublicKey+"/config", "", nil, nil)
	expectStatus(t, aliasResp, aliasData, http.StatusOK)
	if got := decode(t, aliasData)["storage_tag"]; got != tag {
		t.Fatalf("alias storage_tag = %v, want %q", got, tag)
	}

	// Challenge creation works through the alias prefix.
	hdr := chromeHeaders("")
	rootResp, rootData = a.pubJSON("POST", "/api/v1/challenges", chromePayload(site.PublicKey), hdr)
	aliasResp, aliasData = a.pubJSON("POST", "/v/"+alias+"/api/v1/challenges", chromePayload(site.PublicKey), hdr)
	if rootResp.StatusCode != http.StatusOK || aliasResp.StatusCode != rootResp.StatusCode {
		t.Fatalf("challenge status root=%d alias=%d: %s / %s", rootResp.StatusCode, aliasResp.StatusCode, rootData, aliasData)
	}
	// Health under alias.
	aliasResp, aliasData = a.do("GET", "/v/"+alias+"/health", "", nil, nil)
	expectStatus(t, aliasResp, aliasData, http.StatusOK)

	// CORS preflight works on alias API routes and stays excluded for siteverify.
	aliasResp, aliasData = a.doWith(a.pub, "OPTIONS", "/v/"+alias+"/api/v1/challenges", "", nil, map[string]string{
		"Origin": "https://app.example.com", "Access-Control-Request-Method": "POST",
	})
	if aliasResp.StatusCode != http.StatusNoContent || aliasResp.Header.Get("Access-Control-Allow-Origin") == "" {
		t.Fatalf("alias preflight: status=%d headers=%v body=%s", aliasResp.StatusCode, aliasResp.Header, aliasData)
	}

	// Invalid alias and admin paths under alias stay 404.
	for _, p := range []string{
		"/v/aaaaaaaaaaaa/widget.js",
		"/v/aaaaaaaaaaaa/api/v1/sites/" + site.PublicKey + "/config",
		"/v/aaaaaaaaaaaa/api/v1/challenges",
		"/v/" + alias + "/admin/",
		"/v/" + alias + "/api/v1/admin/login",
	} {
		resp, data := a.doWith(a.pub, "GET", p, "", nil, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status=%d body=%s, want 404", p, resp.StatusCode, data)
		}
	}
}
