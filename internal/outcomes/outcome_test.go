package outcomes

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

func TestOf(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"no error is a read", nil, Read},
		{"missing file", fs.ErrNotExist, Absent},
		{"missing file through a path error", &fs.PathError{Op: "open", Path: "/etc/x", Err: syscall.ENOENT}, Absent},
		{
			// A component of the path is a regular file: the path cannot
			// exist, it is not a failure of the host.
			"not a directory",
			&fs.PathError{Op: "open", Path: "/etc/x/y", Err: syscall.ENOTDIR},
			Absent,
		},
		{"permission denied", fs.ErrPermission, Denied},
		{"permission denied through a path error", &fs.PathError{Op: "open", Path: "/etc/shadow", Err: syscall.EACCES}, Denied},
		{"other I/O error", errors.New("input/output error"), Failed},
		{"deadline is a failure, not an absence", context.DeadlineExceeded, Failed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Of(tc.err); got != tc.want {
				t.Fatalf("Of(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestOfFollowsWrapping(t *testing.T) {
	wrapped := fmt.Errorf("reading /etc/consul.d: %w", fs.ErrPermission)
	if got := Of(wrapped); got != Denied {
		t.Fatalf("Of(wrapped permission) = %q, want %q", got, Denied)
	}
}
