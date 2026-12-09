// Package dockerapi is the Docker Engine HTTP API over its unix socket, as the
// two collectors that need it use it.
//
// Two things make it its own package rather than a helper inside one collector:
// `packages` (§6.10) opens a container's merged directory with it, and
// `containers` (§6.18) asks the same daemon about the same containers for a
// different question. That is transport duplication — two dials, two calls —
// not truth duplication: each collector publishes what it owns, and a second
// copy of this client is the private-fork failure mode the repository is
// structured to prevent, one directory up from `internal/pkgdb`.
//
// The client cannot reach the network. The URL host is a constant that never
// goes through DNS or TCP: DialContext ignores it and opens the unix socket the
// collector configured, so "no outbound connection" (SPECS.md §8) is a property
// of this file rather than a promise every caller has to keep.
package dockerapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// MaxResponse bounds one API response. The socket is local IPC (SPECS.md §1.2
// allows it), but it is still an unbounded source: a host with thousands of
// stopped containers must not be able to spend the collector's deadline in one
// read. A response over the cap is an error, not a truncated document — half a
// container list read as a whole one is the silently incomplete answer §1.3
// forbids.
const MaxResponse = 8 << 20

// DialTimeout bounds the reachability probe. A socket file with no daemon
// behind it must fail fast, not at the collector's deadline.
const DialTimeout = 3 * time.Second

// DefaultTimeout bounds one request. Callers cap it further at whatever is left
// of their own deadline with TimeoutFor.
const DefaultTimeout = 10 * time.Second

// Client talks to one runtime's unix socket.
type Client struct {
	http     *http.Client
	max      int64
	closeFn  func()
	requests int
}

// Options tunes one client. Zero values are the safe ones: the default timeout
// and the hard response cap.
type Options struct {
	// Timeout bounds one request. Both collectors cap it further at whatever
	// is left of their own deadline with TimeoutFor.
	Timeout time.Duration
	// MaxResponse overrides the hard cap. A caller may lower it; a value above
	// [MaxResponse] is clamped, because the cap is a safety bound and not a
	// tuning knob, and silently reading more than the bound would be worse
	// than ignoring a configuration error.
	MaxResponse int64
}

// Dial returns a client for the socket at addr, an absolute host path (the
// caller joins the audited root's directory itself; this package opens a path,
// it does not resolve one).
func Dial(addr string, opt Options) *Client {
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	max := opt.MaxResponse
	if max <= 0 || max > MaxResponse {
		max = MaxResponse
	}
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", addr)
		},
	}
	return &Client{
		http:    &http.Client{Transport: transport, Timeout: timeout},
		max:     max,
		closeFn: transport.CloseIdleConnections,
	}
}

// Close releases the idle connections. It writes nothing.
func (c *Client) Close() {
	if c != nil && c.closeFn != nil {
		c.closeFn()
	}
}

// Requests reports how many HTTP requests this client sent. Callers publish it
// nowhere; it exists so a test can assert that an absent runtime costs zero
// calls instead of one failing dial per container.
func (c *Client) Requests() int { return c.requests }

// StatusError is a response that is not 200, with the status kept so a caller
// can map a refusal to its own code instead of collapsing everything into
// "incomplete".
type StatusError struct {
	Status int
	// Body carries the daemon's own words when it sent any, up to a few
	// hundred bytes. Docker explains itself in JSON here, and an operator
	// reading "answered 500" instead of the sentence wastes an afternoon.
	Body string
}

func (e *StatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("docker API answered %d", e.Status)
	}
	return fmt.Sprintf("docker API answered %d: %s", e.Status, e.Body)
}

// Refused reports whether the daemon refused us rather than failed us: 401 and
// 403 are the "you may not ask" pair, and they are a coverage fact (§7), not a
// broken daemon.
func (e *StatusError) Refused() bool {
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden
}

// IsRefusal reports whether err is a refusal, for callers that only map codes.
func IsRefusal(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Refused()
}

// Get performs one GET and returns the body. The path is API-relative
// ("/containers/json?all=true").
func (c *Client) Get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	c.requests++
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	// The body is drained by the bounded read below, so a Close error is a
	// transport detail on a connection already finished with; it is named so
	// errcheck can see the discard rather than the omission.
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > c.max {
		return nil, fmt.Errorf("response larger than %d bytes", c.max)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{Status: resp.StatusCode, Body: bodyExcerpt(body)}
	}
	return body, nil
}

// GetJSON performs one GET and decodes the body into v. A body that does not
// decode is reported with the endpoint named, because "unexpected end of JSON"
// on its own names nothing an operator can act on.
func (c *Client) GetJSON(ctx context.Context, path string, v any) error {
	body, err := c.Get(ctx, path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%s: cannot decode the response: %w", path, err)
	}
	return nil
}

// TimeoutFor caps a request at whatever is left of the collector's deadline, so
// a slow daemon cannot be the reason the whole result is late.
func TimeoutFor(ctx context.Context, def time.Duration) time.Duration {
	if def <= 0 {
		def = DefaultTimeout
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return def
	}
	if left := time.Until(deadline); left > 0 && left < def {
		return left
	}
	return def
}

// Probe dials the socket and closes it: the cheap "is there a daemon here"
// question, answered without an HTTP request. The error is the dial's own, so a
// caller can tell a missing socket (fs.ErrNotExist) from a refusal
// (fs.ErrPermission) from a stale file with nothing behind it.
func Probe(socket string) error {
	conn, err := net.DialTimeout("unix", socket, DialTimeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// bodyExcerpt keeps the first few hundred bytes of an error body: enough for
// the daemon's own sentence, short enough for a note.
func bodyExcerpt(body []byte) string {
	const max = 200
	if len(body) > max {
		return string(body[:max]) + "…"
	}
	return string(body)
}
