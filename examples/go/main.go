// Command go-example is a small net/http server showing the Verity Go
// middleware protecting a POST endpoint and serving a demo page with the widget.
package main

import (
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/vaproh/verity/sdk/go/verity"
)

type pageData struct {
	BaseURL string
	SiteKey string
}

const pageHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Verity Go example</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 440px; margin: 48px auto; padding: 0 16px; color: #18181b; }
    label { display: block; margin: 12px 0 4px; font-size: 14px; }
    input[type=email] { width: 100%; padding: 8px 10px; border: 1px solid #d4d4d8; border-radius: 8px; box-sizing: border-box; }
    button { margin-top: 16px; padding: 10px 16px; border: 0; border-radius: 8px; background: #6366f1; color: #fff; font-size: 15px; cursor: pointer; }
    button:disabled { opacity: .5; cursor: not-allowed; }
    #captcha { margin-top: 16px; }
    #result { margin-top: 16px; font-size: 14px; white-space: pre-wrap; }
  </style>
</head>
<body>
  <h1>Create account</h1>
  <form id="form">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" required placeholder="you@example.com">
    <div id="captcha"></div>
    <button id="submit" type="submit" disabled>Create account</button>
  </form>
  <pre id="result"></pre>

  <script src="{{.BaseURL}}/widget.js"></script>
  <script>
    const baseURL = {{.BaseURL}};
    const sitekey = {{.SiteKey}};
    const form = document.getElementById("form");
    const submit = document.getElementById("submit");
    const result = document.getElementById("result");
    let token = "";

    if (!window.Verity) {
      result.textContent = "Could not load " + baseURL + "/widget.js. Check VERITY_BASE_URL.";
    } else {
      const widget = Verity.render("#captcha", {
        sitekey,
        action: "demo",
        apiBase: baseURL,
        callback(t) { token = t; submit.disabled = false; result.textContent = "Verified. Token ready."; },
        expired() { token = ""; submit.disabled = true; result.textContent = "Token expired. Please verify again."; },
        error(err) { result.textContent = "Widget error: " + err.code + " - " + err.message; }
      });

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        submit.disabled = true;
        result.textContent = "Verifying...";
        try {
          const res = await fetch("/submit", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Verity-Token": token },
            body: JSON.stringify({ email: document.getElementById("email").value })
          });
          const body = await res.json().catch(() => ({}));
          if (res.ok) {
            result.textContent = "Server response: " + JSON.stringify(body);
          } else {
            result.textContent = "Rejected (" + res.status + "): " + JSON.stringify(body);
          }
        } catch (e) {
          result.textContent = "Request failed: " + e.message;
        }
        token = "";
        widget.reset();
        submit.disabled = true;
      });
    }
  </script>
</body>
</html>
`

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	port := envOr("PORT", "8090")
	baseURL := strings.TrimRight(envOr("VERITY_BASE_URL", "http://localhost:8080"), "/")
	siteKey := envOr("VERITY_SITEKEY", "pub_your_sitekey")

	tmpl := template.Must(template.New("page").Parse(pageHTML))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := tmpl.Execute(w, pageData{BaseURL: baseURL, SiteKey: siteKey}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	cfg := verity.Config{
		SecretKey: os.Getenv("VERITY_SECRET_KEY"),
		Action:    "demo",
		ServerURL: os.Getenv("VERITY_BASE_URL"),
	}
	if cfg.ServerURL == "" {
		log.Printf("VERITY_BASE_URL is not set: /submit will respond 500 invalid_config until it is configured")
	}

	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email string `json:"email"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"verified": true, "email": in.Email})
	})
	mux.Handle("POST /submit", verity.Middleware(cfg, protected))

	addr := ":" + port
	log.Printf("listening on http://localhost%s (Verity at %s)", addr, baseURL)
	log.Fatal(http.ListenAndServe(addr, mux))
}
