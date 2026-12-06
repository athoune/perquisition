package auditd

import (
	"strings"
	"testing"
)

func TestParseConf(t *testing.T) {
	long := "-w " + strings.Repeat("a", 200)
	text := strings.Join([]string{
		"# the local audit policy",
		"LOCAL_EVENTS = yes",
		"write_logs = no",
		"log_file = /var/log/audit/audit.log",
		"log_format = ENRICHED",
		"flush = incremental_async",
		"freq = 50",
		"num_logs = 5",
		"max_log_file = 8",
		"max_log_file_action = ROTATE",
		"space_left = 75",
		"admin_space_left = 5%",
		"disk_full_action = SUSPEND",
		"transport = TCP", // remote half: ignored by name, not a parse error
		long,
		"a line with no equals sign",
	}, "\n")

	settings, unparsed := parseConf(text)

	if v, ok := settings["local_events"].(bool); !ok || !v {
		t.Errorf("local_events = %v (%T), want true: keys are case-insensitive, yes/no is a bool", settings["local_events"], settings["local_events"])
	}
	if v, ok := settings["write_logs"].(bool); !ok || v {
		t.Errorf("write_logs = %v, want false", settings["write_logs"])
	}
	if v, ok := settings["freq"].(int); !ok || v != 50 {
		t.Errorf("freq = %v (%T), want the number 50", settings["freq"], settings["freq"])
	}
	if v, ok := settings["space_left"].(string); !ok || v != "75" {
		t.Errorf("space_left = %v (%T), want the string \"75\"", settings["space_left"], settings["space_left"])
	}
	if v, ok := settings["admin_space_left"].(string); !ok || v != "5%" {
		t.Errorf("admin_space_left = %v (%T), want \"5%%\": a percent is not a number we may invent", settings["admin_space_left"], settings["admin_space_left"])
	}
	if _, present := settings["transport"]; present {
		t.Error("transport was published: the remote half is outside the allowlist")
	}
	if len(unparsed) != 2 {
		t.Fatalf("unparsed = %v, want the over-long line and the line with no '='", unparsed)
	}
	if unparsed[0].Line != 15 || !strings.Contains(unparsed[0].Reason, "160") {
		t.Errorf("unparsed[0] = %+v, want line 15 and the daemon's own skip reason", unparsed[0])
	}
	if unparsed[1].Line != 16 || !strings.Contains(unparsed[1].Reason, "'='") {
		t.Errorf("unparsed[1] = %+v, want line 16", unparsed[1])
	}
}

func TestParseConfRefusesTheCoerced(t *testing.T) {
	// A value that does not fit its key's grammar is unparsed, not coerced:
	// auditd would refuse the file at startup, and publishing a guess would
	// publish a configuration the daemon rejected.
	_, unparsed := parseConf("local_events = yes-ish\nfreq = fifty\nlog_file =\n")
	if len(unparsed) != 3 {
		t.Fatalf("unparsed = %v, want three refusals", unparsed)
	}
	for i, want := range []string{"yes or no", "number", "empty value"} {
		if !strings.Contains(unparsed[i].Reason, want) {
			t.Errorf("unparsed[%d].Reason = %q, want it to name %q", i, unparsed[i].Reason, want)
		}
	}
}
