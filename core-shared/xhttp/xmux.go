package xhttp

import (
	"net"
	"net/http"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// XmuxOptions governs HTTP connection reuse separately from outbound multiplexing.
type XmuxOptions struct {
	MaxConcurrency  IntRange `json:"maxConcurrency"`
	MaxConnections  IntRange `json:"maxConnections"`
	MaxReuse        IntRange `json:"cMaxReuseTimes"`
	MaxRequests     IntRange `json:"hMaxRequestTimes"`
	ReusableSeconds IntRange `json:"hMaxReusableSecs"`
	KeepAlivePeriod int      `json:"hKeepAlivePeriod"`
}

func (o *XmuxOptions) validate() error {
	if o == nil {
		return nil
	}
	for _, r := range []IntRange{o.MaxConcurrency, o.MaxConnections, o.MaxReuse, o.MaxRequests, o.ReusableSeconds} {
		if r.From < 0 || r.To < r.From || r.To > 1<<31-1 {
			return E.New("invalid XHTTP xmux range")
		}
	}
	if o.KeepAlivePeriod < -1 || o.KeepAlivePeriod > 1<<31-1 {
		return E.New("invalid XHTTP xmux keepalive period")
	}
	if o.MaxConcurrency.To > 0 && o.MaxConnections.To > 0 {
		return E.New("XHTTP xmux maxConcurrency conflicts with maxConnections")
	}
	return nil
}

func (o *XmuxOptions) keepAlive(fallback time.Duration) time.Duration {
	if o == nil || o.KeepAlivePeriod == 0 {
		return fallback
	}
	return time.Duration(max(0, o.KeepAlivePeriod)) * time.Second
}

func (c *Client) addTransport(tr *clientTransport) {
	if opts := c.options.Xmux; opts != nil {
		tr.maxStreams = opts.MaxConcurrency.Rand()
		tr.maxReuse = opts.MaxReuse.Rand()
		tr.maxRequests = opts.MaxRequests.Rand()
		if secs := opts.ReusableSeconds.Rand(); secs > 0 {
			tr.expires = time.Now().Add(time.Duration(secs) * time.Second)
		}
	}
	c.pool = append(c.pool, tr)
}

func (t *clientTransport) roundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.requests++
	t.mu.Unlock()
	return t.rt.RoundTrip(req)
}

func (t *clientTransport) requestLimitReached() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return (t.maxRequests > 0 && t.requests >= t.maxRequests) ||
		(!t.expires.IsZero() && time.Now().After(t.expires))
}

func (t *clientTransport) exhausted() bool {
	return (t.maxReuse > 0 && t.reuse >= t.maxReuse) ||
		(t.maxRequests > 0 && t.requests >= t.maxRequests) ||
		(!t.expires.IsZero() && time.Now().After(t.expires))
}

// Rotate exhausted transports without interrupting their active downlinks.
func (c *Client) acquireTransport() (*clientTransport, error) {
	var toShutdown []*clientTransport
	defer func() {
		for _, tr := range toShutdown {
			_ = tr.shutdown()
		}
	}()

	c.trMu.Lock()
	defer c.trMu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}

	for {
		var best *clientTransport
		var bestLoad, reusable int
		kept := c.pool[:0]
		for _, tr := range c.pool {
			tr.mu.Lock()
			if tr.retired || tr.exhausted() {
				tr.retired = true
				idle := tr.activeStreams == 0
				tr.mu.Unlock()
				if idle {
					toShutdown = append(toShutdown, tr)
				} else {
					// Retain active leases so a network reset can still close their sockets.
					kept = append(kept, tr)
				}
				continue
			}
			kept = append(kept, tr)
			reusable++
			load := tr.activeStreams
			if (tr.maxStreams == 0 || load < tr.maxStreams) && (best == nil || load < bestLoad) {
				best, bestLoad = tr, load
			}
			tr.mu.Unlock()
		}
		clear(c.pool[len(kept):])
		c.pool = kept

		if best != nil && !(bestLoad > 0 && reusable < c.maxConnections) {
			best.mu.Lock()
			if !best.retired && !best.exhausted() && (best.maxStreams == 0 || best.activeStreams < best.maxStreams) {
				best.activeStreams++
				best.reuse++
				best.mu.Unlock()
				return best, nil
			}
			best.mu.Unlock()
			// Candidate retired or exhausted concurrently while scanning the rest of the pool; rescan.
			continue
		}

		tr, err := c.newTransport()
		if err != nil {
			return nil, err
		}
		c.addTransport(tr)
		tr.mu.Lock()
		tr.activeStreams++
		tr.reuse++
		tr.mu.Unlock()
		return tr, nil
	}
}

func (c *Client) closePool(permanent bool) error {
	c.trMu.Lock()
	c.closed = c.closed || permanent
	old := c.pool
	c.pool = nil
	c.trMu.Unlock()
	var first error
	for _, tr := range old {
		if err := tr.retire(); first == nil {
			first = err
		}
	}
	return first
}
