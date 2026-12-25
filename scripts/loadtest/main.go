// Command loadtest is a small, dependency-free HTTP load generator for Verity.
//
// It exercises the real hot paths end to end:
//
//	POST /api/v1/challenges  (clean Chrome request + browser report -> passive token)
//	POST /api/v1/siteverify  (redeem the token once)
//
// When -sitekey/-secret are omitted it signs in to the admin API, creates a
// temporary site and uses its keys (requires -admin-password).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type options struct {
	baseURL     string
	siteKey     string
	secret      string
	adminUser   string
	adminPass   string
	concurrency int
	duration    time.Duration
	rateLimit   int
	xForwarded  bool
	siteName    string
	timeout     time.Duration
}

type result struct {
	mu           sync.Mutex
	createNS     []int64
	verifyNS     []int64
	create53     int64
	create429    int64
	create5xx    int64
	createOther  int64
	verified     int64
	challenges   int64
	svOK         int64
	svFail       int64
	svErr        int64
	sv429        int64
	unexpected   int64
	createStatus map[int]int64
}

func main() {
	opt := options{}
	flag.StringVar(&opt.baseURL, "url", "http://127.0.0.1:8080", "Verity base URL")
	flag.StringVar(&opt.siteKey, "sitekey", "", "public site key (optional; provisioned via admin API when empty)")
	flag.StringVar(&opt.secret, "secret", "", "secret site key (optional; provisioned via admin API when empty)")
	flag.StringVar(&opt.adminUser, "admin-user", "admin", "admin username for provisioning")
	flag.StringVar(&opt.adminPass, "admin-password", os.Getenv("VERITY_ADMIN_PASSWORD"), "admin password for provisioning")
	flag.IntVar(&opt.concurrency, "concurrency", 50, "concurrent workers")
	flag.DurationVar(&opt.duration, "duration", 15*time.Second, "test duration")
	flag.DurationVar(&opt.timeout, "timeout", 10*time.Second, "per-request timeout")
	flag.IntVar(&opt.rateLimit, "rate", 0, "optional global request rate limit (requests per second, 0 = unlimited)")
	flag.BoolVar(&opt.xForwarded, "xff", true, "rotate X-Forwarded-For client IPs (server must trust this peer)")
	flag.StringVar(&opt.siteName, "site-name", "", "name for the provisioned site (default loadtest-<unix>)")
	flag.Parse()
	opt.baseURL = strings.TrimRight(opt.baseURL, "/")

	if opt.siteKey == "" || opt.secret == "" {
		key, secret, err := provision(opt)
		if err != nil {
			fmt.Fprintln(os.Stderr, "provisioning failed:", err)
			os.Exit(2)
		}
		opt.siteKey, opt.secret = key, secret
		fmt.Printf("provisioned site: sitekey=%s\n", key)
	}

	res := &result{createStatus: map[int]int64{}}
	ctx, cancel := context.WithTimeout(context.Background(), opt.duration+5*time.Second)
	defer cancel()
	start := time.Now()
	deadline := start.Add(opt.duration)

	var ticker *time.Ticker
	var tokens chan struct{}
	if opt.rateLimit > 0 {
		tokens = make(chan struct{}, opt.rateLimit)
		ticker = time.NewTicker(time.Second / time.Duration(opt.rateLimit))
		defer ticker.Stop()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					select {
					case tokens <- struct{}{}:
					default:
					}
				}
			}
		}()
	}

	// Each worker uses its own HTTP client and rotates between a pool of IPs.
	var wg sync.WaitGroup
	for w := 0; w < opt.concurrency; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			client := &http.Client{Timeout: opt.timeout, Transport: &http.Transport{
				MaxIdleConnsPerHost: 4, MaxConnsPerHost: 4, IdleConnTimeout: 30 * time.Second, DisableCompression: true,
			}}
			ipCounter := id * 100003
			for time.Now().Before(deadline) {
				if tokens != nil {
					select {
					case <-ctx.Done():
						return
					case <-tokens:
					}
					if time.Now().After(deadline) {
						return
					}
				}
				ipCounter++
				xff := ""
				if opt.xForwarded {
					xff = fmt.Sprintf("10.%d.%d.%d", (ipCounter>>16)&255, (ipCounter>>8)&255, ipCounter&255)
				}
				token, status := createChallenge(ctx, client, opt, xff, res)
				if status != 0 {
					res.mu.Lock()
					res.createStatus[status]++
					res.mu.Unlock()
				}
				if token == "" {
					continue
				}
				svDone := make(chan struct{})
				go func() {
					defer close(svDone)
					verifyToken(ctx, client, opt, token, res)
				}()
				select {
				case <-svDone:
				case <-ctx.Done():
					return
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)

	// Report.
	p := func(name string, v []int64) {
		if len(v) == 0 {
			fmt.Printf("%-22s n=0\n", name)
			return
		}
		s := append([]int64(nil), v...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		pct := func(q float64) float64 {
			idx := int(q * float64(len(s)-1))
			return float64(s[idx]) / 1e6
		}
		sum := int64(0)
		for _, x := range s {
			sum += x
		}
		fmt.Printf("%-22s n=%-7d avg=%.2fms p50=%.2fms p95=%.2fms p99=%.2fms max=%.2fms\n",
			name, len(s), float64(sum)/float64(len(s))/1e6, pct(0.50), pct(0.95), pct(0.99), float64(s[len(s)-1])/1e6)
	}
	fmt.Printf("\nVerity load test — %s, %d workers, %.1fs\n", opt.baseURL, opt.concurrency, elapsed.Seconds())
	p("challenges", res.createNS)
	p("siteverify", res.verifyNS)
	fmt.Printf("challenges: 200=%d  429=%d  5xx=%d  other=%d  statuses=%v\n", res.create53, res.create429, res.create5xx, res.createOther, res.createStatus)
	fmt.Printf("outcomes:   passive_tokens=%d  interactive_challenges=%d  siteverify_ok=%d  siteverify_fail=%d  siteverify_429=%d\n",
		res.verified, res.challenges, res.svOK, res.svFail, res.sv429)
	fmt.Printf("throughput: %.0f challenge req/s, %.0f siteverify req/s, %.0f completed flows/s\n",
		float64(res.create53)/elapsed.Seconds(), float64(res.svOK)/elapsed.Seconds(), float64(res.svOK)/elapsed.Seconds())
	if res.create5xx > 0 || res.svErr > 0 || res.unexpected > 0 {
		fmt.Printf("errors:     create_5xx=%d  siteverify_errors=%d  unexpected=%d\n", res.create5xx, res.svErr, res.unexpected)
	}
	if res.create5xx > 0 || res.unexpected > 0 {
		os.Exit(1)
	}
}

func provision(opt options) (string, string, error) {
	if opt.adminPass == "" {
		return "", "", fmt.Errorf("set -sitekey/-secret or provide -admin-password / VERITY_ADMIN_PASSWORD")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 15 * time.Second, Jar: jar}
	loginBody, _ := json.Marshal(map[string]string{"username": opt.adminUser, "password": opt.adminPass})
	resp, err := client.Post(opt.baseURL+"/api/v1/admin/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("login failed (%d): %s", resp.StatusCode, data)
	}
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(data, &login)

	name := opt.siteName
	if name == "" {
		name = fmt.Sprintf("loadtest-%d", time.Now().Unix())
	}
	body, _ := json.Marshal(map[string]string{"name": name})
	req, _ := http.NewRequest("POST", opt.baseURL+"/api/v1/admin/sites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", login.CSRF)
	resp2, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp2.Body.Close()
	data2, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != 201 {
		return "", "", fmt.Errorf("create site failed (%d): %s", resp2.StatusCode, data2)
	}
	var created struct {
		Keys struct {
			PublicKey string `json:"public_key"`
			SecretKey string `json:"secret_key"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data2, &created); err != nil {
		return "", "", err
	}
	return created.Keys.PublicKey, created.Keys.SecretKey, nil
}

var payloadCache sync.Map

func challengePayload(siteKey string) []byte {
	if v, ok := payloadCache.Load(siteKey); ok {
		return v.([]byte)
	}
	b, _ := json.Marshal(map[string]any{
		"sitekey": siteKey, "action": "loadtest", "hostname": "loadtest.local",
		"browser": map[string]any{"js": true, "webcrypto": true, "worker": true, "init_ms": 9},
	})
	payloadCache.Store(siteKey, b)
	return b
}

func newBrowserRequest(ctx context.Context, method, url string, body []byte, opt options, xff string) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	h := req.Header
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	h.Set("User-Agent", chromeUA)
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	h.Set("Sec-Fetch-Site", "cross-site")
	h.Set("Sec-Fetch-Mode", "cors")
	h.Set("Sec-Fetch-Dest", "empty")
	h.Set("Sec-CH-UA", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	h.Set("Origin", "https://loadtest.local")
	if xff != "" {
		h.Set("X-Forwarded-For", xff)
	}
	return req
}

func createChallenge(ctx context.Context, client *http.Client, opt options, xff string, res *result) (string, int) {
	req := newBrowserRequest(ctx, "POST", opt.baseURL+"/api/v1/challenges", challengePayload(opt.siteKey), opt, xff)
	t0 := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(t0).Nanoseconds()
	if err != nil {
		atomic.AddInt64(&res.createOther, 1)
		return "", 0
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	res.mu.Lock()
	res.createNS = append(res.createNS, elapsed)
	res.mu.Unlock()
	code := resp.StatusCode
	if code != 200 {
		switch {
		case code == 429:
			atomic.AddInt64(&res.create429, 1)
		case code >= 500:
			atomic.AddInt64(&res.create5xx, 1)
		default:
			atomic.AddInt64(&res.createOther, 1)
		}
		return "", code
	}
	atomic.AddInt64(&res.create53, 1)
	var out struct {
		Status string `json:"status"`
		Token  string `json:"token"`
	}
	_ = json.Unmarshal(data, &out)
	switch out.Status {
	case "verified":
		atomic.AddInt64(&res.verified, 1)
		return out.Token, code
	case "challenge":
		atomic.AddInt64(&res.challenges, 1)
	default:
		atomic.AddInt64(&res.unexpected, 1)
	}
	return "", code
}

func verifyToken(ctx context.Context, client *http.Client, opt options, token string, res *result) {
	body, _ := json.Marshal(map[string]string{"secret": opt.secret, "response": token})
	req, _ := http.NewRequestWithContext(ctx, "POST", opt.baseURL+"/api/v1/siteverify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	t0 := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(t0).Nanoseconds()
	if err != nil {
		atomic.AddInt64(&res.svErr, 1)
		return
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	res.mu.Lock()
	res.verifyNS = append(res.verifyNS, elapsed)
	res.mu.Unlock()
	if resp.StatusCode == 429 {
		atomic.AddInt64(&res.sv429, 1)
		return
	}
	if resp.StatusCode != 200 {
		atomic.AddInt64(&res.svErr, 1)
		return
	}
	var out struct {
		Success bool `json:"success"`
	}
	if json.Unmarshal(data, &out) == nil && out.Success {
		atomic.AddInt64(&res.svOK, 1)
	} else {
		atomic.AddInt64(&res.svFail, 1)
	}
}
