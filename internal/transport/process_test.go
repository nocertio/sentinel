package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	commonsentinel "nocert.io/common/pkg/api/sentinel"
)

func writeBootID(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "boot_id")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewProcessIdentity_FormatAndBootHash(t *testing.T) {
	const bootID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n"
	identity := NewProcessIdentity(writeBootID(t, bootID))

	if !commonsentinel.ValidProcessToken(identity.Instance) {
		t.Fatalf("instance %q is not a valid process token", identity.Instance)
	}
	sum := sha256.Sum256([]byte(bootID))
	if want := hex.EncodeToString(sum[:16]); identity.Boot != want {
		t.Fatalf("boot = %q, want %q", identity.Boot, want)
	}
	if again := NewProcessIdentity(writeBootID(t, bootID)); again.Boot != identity.Boot {
		t.Fatal("boot must be stable for the same boot id")
	}
}

func TestNewProcessIdentity_InstanceDiffersPerCall(t *testing.T) {
	path := writeBootID(t, "same-boot")
	first, second := NewProcessIdentity(path), NewProcessIdentity(path)
	if first.Instance == second.Instance {
		t.Fatal("two processes must not share an instance token")
	}
}

func TestNewProcessIdentity_UnreadableBootIDIsRandom(t *testing.T) {
	for name, path := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "absent"),
		"empty":   writeBootID(t, ""),
	} {
		t.Run(name, func(t *testing.T) {
			first, second := NewProcessIdentity(path), NewProcessIdentity(path)
			if !commonsentinel.ValidProcessToken(first.Boot) {
				t.Fatalf("boot %q is not a valid process token", first.Boot)
			}
			if first.Boot == second.Boot {
				t.Fatal("an unreadable boot id must yield a per-process random boot")
			}
		})
	}
}
