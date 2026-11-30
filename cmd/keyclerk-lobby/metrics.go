// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Metrics are the lobby's counters (point 22): served on a local listener in Prometheus text form, with no label that
// names a home, an entry or an address; each home receives its own counts over its pull channel instead.
type Metrics struct {
	mu      sync.Mutex
	counter map[string]int64
	perHome map[string]map[string]int64 // day -> home -> requests started; today and yesterday only
}

var metricName = regexp.MustCompile(`[^a-z0-9_]`)

func NewMetrics() *Metrics {
	return &Metrics{counter: map[string]int64{}, perHome: map[string]map[string]int64{}}
}

// Inc adds one to a counter; the name is reduced to a-z, 0-9 and _.
func (m *Metrics) Inc(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counter[metricName.ReplaceAllString(strings.ToLower(name), "_")]++
}

// HomeStarted counts a request started for a home, for that home's own counts.
func (m *Metrics) HomeStarted(home string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	day := now.Format("2006-01-02")
	if m.perHome[day] == nil {
		m.perHome[day] = map[string]int64{}
		for d := range m.perHome {
			if d < now.Add(-24*time.Hour).Format("2006-01-02") {
				delete(m.perHome, d)
			}
		}
	}
	m.perHome[day][home]++
}

func (m *Metrics) startedToday(home string, now time.Time) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.perHome[now.Format("2006-01-02")][home]
}

// Handler serves the counters as Prometheus text.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		names := make([]string, 0, len(m.counter))
		for k := range m.counter {
			names = append(names, k)
		}
		sort.Strings(names)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		for _, k := range names {
			fmt.Fprintf(w, "# TYPE keyclerk_lobby_%s_total counter\nkeyclerk_lobby_%s_total %d\n", k, k, m.counter[k])
		}
		m.mu.Unlock()
	})
}
