package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAFloodOfEventsCannotGrowTheLogWithoutBound(t *testing.T) {
	dir := t.TempDir()
	a := OpenAudit(dir, 30)
	minute := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5000; i++ {
		a.Write(Entry{Time: minute.Add(time.Duration(i) * time.Millisecond), Event: "deny", Device: "phone", Dest: "10.9.9.9:22"})
	}
	a.Write(Entry{Time: minute.Add(time.Minute), Event: "connect", Device: "phone", Dest: "192.168.0.10:80"})
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != auditPerMinute+2 {
		t.Fatalf("%d lines for 5001 events", len(lines))
	}
	if !strings.Contains(string(raw), `"event":"suppressed"`) || !strings.Contains(string(raw), "4400 entries left out") {
		t.Fatalf("the log does not say what was left out: %s", lines[len(lines)-2])
	}
}

func TestTheLogFileHasASizeLimit(t *testing.T) {
	dir := t.TempDir()
	a := OpenAudit(dir, 30)
	note := strings.Repeat("x", 4000)
	start := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 4000; i++ {
		// spread over many minutes so the per-minute limit is not what stops it
		a.Write(Entry{Time: start.Add(time.Duration(i) * time.Second), Event: "connect", Note: note})
	}
	info, err := os.Stat(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > auditMaxBytes+8192 {
		t.Fatalf("the log grew to %d bytes", info.Size())
	}
}

func TestADeviceNamedLikeAFingerprintDoesNotConfuseRevocation(t *testing.T) {
	dir := t.TempDir()
	d, err := OpenDevices(dir)
	if err != nil {
		t.Fatal(err)
	}
	fpA := strings.Repeat("ab", 32)
	fpB := strings.Repeat("cd", 32)
	now := time.Now()
	if err := d.Add(Device{Fingerprint: fpA, Name: "phone a", Created: now}); err != nil {
		t.Fatal(err)
	}
	// a second device whose NAME is the first one's fingerprint prefix
	if err := d.Add(Device{Fingerprint: fpB, Name: fpA[:8], Created: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	// the reference matches two devices: nothing is revoked, the owner is told it is ambiguous
	if _, err := d.Revoke(fpA[:8]); err == nil {
		t.Fatal("an ambiguous reference revoked a device")
	}
	if _, ok := d.Active(fpA); !ok {
		t.Fatal("device a was revoked")
	}
	if _, ok := d.Active(fpB); !ok {
		t.Fatal("device b was revoked")
	}
}
