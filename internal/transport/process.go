package transport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
)

// ProcessIdentity lets the backend tell apart processes sharing one key file.
type ProcessIdentity struct {
	Instance string
	Boot     string
}

// NewProcessIdentity derives Boot from the boot id; without one, the backend
// recognizes a restart only after its adoption window.
func NewProcessIdentity(bootIDPath string) ProcessIdentity {
	identity := ProcessIdentity{Instance: randomToken()}
	if bootID, err := os.ReadFile(bootIDPath); err == nil && len(bootID) > 0 {
		sum := sha256.Sum256(bootID)
		identity.Boot = hex.EncodeToString(sum[:16])
	} else {
		identity.Boot = randomToken()
	}
	return identity
}

func randomToken() string {
	token := make([]byte, 16)
	// crypto/rand.Read never returns an error since Go 1.24; it aborts the process instead.
	_, _ = rand.Read(token)
	return hex.EncodeToString(token)
}
