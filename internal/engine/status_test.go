package engine

import (
	"errors"
	"testing"
)

func TestResultValidate(t *testing.T) {
	cases := []struct {
		name   string
		result *Result
		wantOK bool
	}{
		{"ok without error", OK(nil), true},
		{"ok with error", &Result{Status: StatusOK, Error: &Error{Code: CodeNoData}}, false},
		{"skipped with a reason", Skipped(CodeOffline, ""), true},
		{"skipped without a reason", &Result{Status: StatusSkipped}, false},
		{"skipped with a note only", (&Result{Status: StatusSkipped}).WithNote("n/a"), true},
		{"failed", Failed(CodeNotFound, "no /proc", nil), true},
		{"invalid status", &Result{Status: "fine"}, false},
		{"unknown code", &Result{Status: StatusError, Error: &Error{Code: "made_up"}}, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.result.Validate()
			if tc.wantOK && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.wantOK && err == nil {
				t.Fatal("expected a validation error")
			}
		})
	}
}

func TestCodeDefaultMessages(t *testing.T) {
	for code := range codeDocs {
		if !code.Valid() {
			t.Fatalf("%q is documented but not valid", code)
		}
		if code.DefaultMessage() == "" {
			t.Fatalf("%q has no default message", code)
		}
	}
	if Code("nope").Valid() {
		t.Fatal("an unknown code must not validate")
	}
}

func TestFailedKeepsTheCause(t *testing.T) {
	res := Failed(CodeParseFailed, "bad fixture", errors.New("line 3"))
	if res.Error.Detail["cause"] != "line 3" {
		t.Fatalf("cause lost: %v", res.Error.Detail)
	}
}

func TestNotImplementedIsASkip(t *testing.T) {
	res := NotImplemented("systemd")
	if res.Status != StatusSkipped || res.Error.Code != CodeNotImplemented {
		t.Fatalf("got %s/%s", res.Status, res.Error.Code)
	}
}
