package probe

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	Samples       = 3
	minCertMargin = 7 * 24 * time.Hour
)

type Result struct {
	Name    string
	Passed  int
	Latency time.Duration
	Expiry  time.Time
	Err     error
}

func (r Result) Ready() bool { return r.Err == nil && r.Passed == Samples }

// Measure samples different A records when available. Only successful
// handshakes contribute to latency, and a partial pass never qualifies.
func Measure(ctx context.Context, name string) Result {
	r := Result{Name: name}
	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	ips, err := Resolve(lookup, name)
	cancel()
	if err != nil {
		r.Err = err
		return r
	}
	for i := 0; i < Samples; i++ {
		if ctx.Err() != nil {
			r.Err = ctx.Err()
			break
		}
		addr := net.JoinHostPort(ips[i%len(ips)].String(), "443")
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		start := time.Now()
		expiry, err := Handshake(attempt, addr, name, nil)
		elapsed := time.Since(start)
		cancel()
		if err != nil {
			r.Err = err
			continue
		}
		r.Passed++
		r.Latency += elapsed
		if r.Expiry.IsZero() || expiry.Before(r.Expiry) {
			r.Expiry = expiry
		}
	}
	if r.Passed != 0 {
		r.Latency /= time.Duration(r.Passed)
	}
	return r
}

// Rank bounds concurrency across the entire inventory, not per address.
func Rank(ctx context.Context, names []string, measure func(context.Context, string) Result) ([]Result, error) {
	if len(names) == 0 {
		return nil, errors.New("没有可用的授权候选域名")
	}
	results := make([]Result, len(names))
	jobs := make(chan int, len(names))
	for i := range names {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(4, len(names)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := ctx.Err(); err != nil {
					results[i] = Result{Name: names[i], Err: err}
					continue
				}
				results[i] = measure(ctx, names[i])
			}
		}()
	}
	wg.Wait()
	cutoff := time.Now().Add(minCertMargin)
	nearExpiry := func(r Result) bool {
		return r.Ready() && !r.Expiry.IsZero() && r.Expiry.Before(cutoff)
	}
	slices.SortFunc(results, func(a, b Result) int {
		if a.Passed != b.Passed {
			return b.Passed - a.Passed
		}
		if ae, be := nearExpiry(a), nearExpiry(b); ae != be {
			if ae {
				return 1
			}
			return -1
		}
		if a.Latency != b.Latency {
			return cmp.Compare(a.Latency, b.Latency)
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if !results[0].Ready() {
		return results, errors.New("没有连续通过三次 TLS 1.3、证书和 HTTP/2 检查的授权域名")
	}
	return results, nil
}
