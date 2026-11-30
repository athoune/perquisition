package dockerapi

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// socketDir returns a short temporary directory. A unix socket path is capped
// at 104 bytes on macOS and t.TempDir() appends the test name, so the socket
// would not fit.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pqapi")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serve starts an HTTP server on a unix socket inside dir and returns the host
// path of the socket.
func serve(t *testing.T, dir string, h http.Handler) string {
	t.Helper()
	sock := filepath.Join(dir, "test.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestGetAndGetJSON(t *testing.T) {
	dir := socketDir(t)
	sock := serve(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"abc"}]`))
		default:
			http.NotFound(w, r)
		}
	}))

	client := Dial(sock, Options{Timeout: time.Second})
	defer client.Close()
	ctx := context.Background()

	body, err := client.Get(ctx, "/containers/json")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(body) != `[{"Id":"abc"}]` {
		t.Errorf("body = %q", body)
	}

	var list []struct{ Id string }
	if err := client.GetJSON(ctx, "/containers/json", &list); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if len(list) != 1 || list[0].Id != "abc" {
		t.Errorf("decoded %+v", list)
	}
	if got := client.Requests(); got != 2 {
		t.Errorf("Requests() = %d, want 2", got)
	}
}

func TestRefusalIsNotAFailure(t *testing.T) {
	dir := socketDir(t)
	sock := serve(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"permission denied while trying to connect"}`))
	}))

	client := Dial(sock, Options{Timeout: time.Second})
	defer client.Close()

	_, err := client.Get(context.Background(), "/info")
	if err == nil {
		t.Fatal("expected an error")
	}
	if !IsRefusal(err) {
		t.Errorf("IsRefusal(%v) = false, want true", err)
	}
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusForbidden {
		t.Fatalf("error is not a *StatusError with 403: %v", err)
	}
	// The daemon's own sentence is kept: "answered 403" alone wastes an
	// operator's afternoon.
	if !strings.Contains(se.Error(), "permission denied") {
		t.Errorf("error %q dropped the daemon's message", se.Error())
	}
	if se.Refused() != true {
		t.Error("Refused() = false")
	}
}

func TestServerErrorIsNotARefusal(t *testing.T) {
	dir := socketDir(t)
	sock := serve(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))

	client := Dial(sock, Options{Timeout: time.Second})
	defer client.Close()

	_, err := client.Get(context.Background(), "/info")
	if err == nil {
		t.Fatal("expected an error")
	}
	if IsRefusal(err) {
		t.Errorf("a 500 is a failure, not a refusal: %v", err)
	}
}

func TestProbeMissingSocket(t *testing.T) {
	err := Probe(filepath.Join(socketDir(t), "absent.sock"))
	if err == nil {
		t.Fatal("expected an error for a missing socket")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want fs.ErrNotExist", err)
	}
}

func TestProbeLiveSocket(t *testing.T) {
	dir := socketDir(t)
	sock := serve(t, dir, http.NotFoundHandler())
	if err := Probe(sock); err != nil {
		t.Fatalf("Probe on a listening socket: %v", err)
	}
}

// TestDeadlineCapsTheRequest is the property that keeps a slow daemon from
// being the reason a whole audit is late.
func TestTimeoutFor(t *testing.T) {
	if got := TimeoutFor(context.Background(), 10*time.Second); got != 10*time.Second {
		t.Errorf("no deadline: %v", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if got := TimeoutFor(ctx, 10*time.Second); got > 2*time.Second {
		t.Errorf("deadline not applied: %v", got)
	}
	if got := TimeoutFor(context.Background(), 0); got != DefaultTimeout {
		t.Errorf("zero default = %v, want %v", got, DefaultTimeout)
	}
}
