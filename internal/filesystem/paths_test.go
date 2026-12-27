//go:build linux

package filesystem

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSearchPathsIncludeKubernetesControlPlanePKI(t *testing.T) {
	paths := SearchPaths()
	assert.Contains(t, paths, "/etc/kubernetes/pki/")
	assert.Contains(t, paths, "/var/lib/kubelet/pki/")
	assert.Contains(t, paths, "/var/lib/rancher/k3s/server/tls/")
	assert.Contains(t, paths, "/var/lib/rancher/rke2/server/tls/")
}

func TestSystemBundleIsRecognizedByItsTarget(t *testing.T) {
	root := t.TempDir()
	bundles := filepath.Join(root, "extracted") + "/"
	bundle := filepath.Join(bundles, "pem", "tls-ca-bundle.pem")
	require.NoError(t, os.MkdirAll(filepath.Dir(bundle), 0o755))
	require.NoError(t, os.WriteFile(bundle, nil, 0o644))
	name := filepath.Join(root, "cert.pem")
	alias := filepath.Join(root, "alias.pem")
	require.NoError(t, os.Symlink(bundle, name))
	require.NoError(t, os.Symlink("cert.pem", alias))
	assert.True(t, linksInto(name, bundles))
	assert.True(t, linksInto(alias, bundles))

	require.NoError(t, os.Remove(name))
	assert.False(t, linksInto(name, bundles), "missing file")
	require.NoError(t, os.WriteFile(name, nil, 0o644))
	assert.False(t, linksInto(name, bundles), "a certificate installed under the name of the link")

	// Tutorials install a server certificate under this name.
	assert.False(t, IsExcluded("/etc/ssl/cert.pem"))
}

func TestKubeletPodSecretMountsAreExcluded(t *testing.T) {
	// Secret volumes mounted into pods (tmpfs, root-only) contain private keys
	// next to certs; they must never be walked even if permissions would allow.
	assert.True(t, IsExcluded("/var/lib/kubelet/pods/9a1b/volumes/kubernetes.io~secret/tls/tls.crt"))
}
