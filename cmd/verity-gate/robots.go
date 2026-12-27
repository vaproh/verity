package main

import (
	"bufio"
	"os"
	"strings"
	"sync"
	"time"
)

// robotsList caches an ai.robots.txt style User-agent/Allow/Disallow list and
// polls the file mtime (and size) on lookups.
type robotsList struct {
	path string

	mu      sync.Mutex
	loaded  bool
	modTime time.Time
	size    int64
	agents  map[string]bool // lowercase agent substring -> allowed
}

func newRobotsList(path string) *robotsList {
	return &robotsList{path: path}
}

func (rl *robotsList) lookup(ua string) (allowed, matched bool) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.reloadLocked()
	if len(rl.agents) == 0 {
		return false, false
	}
	lower := strings.ToLower(ua)
	bestLen := -1
	bestAllowed := false
	for agent, allow := range rl.agents {
		if agent != "*" && !strings.Contains(lower, agent) {
			continue
		}
		n := len(agent)
		if agent == "*" {
			n = 0
		}
		if n > bestLen || (n == bestLen && !allow) {
			bestLen = n
			bestAllowed = allow
			matched = true
		}
	}
	return bestAllowed, matched
}

func (rl *robotsList) reloadLocked() {
	fi, err := os.Stat(rl.path)
	if err != nil {
		if os.IsNotExist(err) {
			rl.loaded = false
			rl.agents = nil
			rl.modTime = time.Time{}
			rl.size = 0
		}
		return
	}
	if rl.loaded && fi.ModTime().Equal(rl.modTime) && fi.Size() == rl.size {
		return
	}
	raw, err := os.ReadFile(rl.path)
	if err != nil {
		return
	}
	rl.agents = parseRobots(string(raw))
	rl.modTime = fi.ModTime()
	rl.size = fi.Size()
	rl.loaded = true
}

func parseRobots(raw string) map[string]bool {
	agents := map[string]bool{}
	var current []string
	seenDirective := false
	disallow := false
	allow := false
	flush := func() {
		if len(current) == 0 {
			return
		}
		if disallow {
			for _, a := range current {
				agents[a] = false
			}
		} else if allow {
			for _, a := range current {
				agents[a] = true
			}
		}
		current = nil
		seenDirective = false
		disallow = false
		allow = false
	}
	scanner := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(raw, "\ufeff")))
	scanner.Buffer(make([]byte, 0, 4096), 64<<10)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "user-agent":
			if seenDirective {
				flush()
			}
			if val != "" {
				current = append(current, strings.ToLower(val))
			}
		case "allow":
			if len(current) > 0 && val != "" {
				seenDirective = true
				allow = true
			}
		case "disallow":
			if len(current) > 0 && val != "" {
				seenDirective = true
				disallow = true
			}
		}
	}
	flush()
	return agents
}
