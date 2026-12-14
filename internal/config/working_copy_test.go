package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkingCopyReplacesARejectedFile(t *testing.T) {
	dir := t.TempDir()
	path, copyPath := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "state", "config.yaml")
	require.NoError(t, os.Mkdir(filepath.Dir(copyPath), 0700))
	write := func(content string) { require.NoError(t, os.WriteFile(path, []byte(content), 0600)) }

	write("server_url: https://nocert.example\nenroll_token: ncse_secret\nallow_network_scan: false\npolling_interval: 45s\n" +
		"kubernetes_clusters:\n  - name: prod\n    kubeconfig: /etc/kube.yaml\n")
	working, rejected, err := LoadOrRestore(path, copyPath)
	require.NoError(t, err)
	require.NoError(t, rejected)
	require.False(t, working.Restored)
	data, err := working.WorkingCopy()
	require.NoError(t, err)
	require.NotContains(t, string(data), "ncse_secret")
	require.Equal(t, "ncse_secret", working.EnrollToken)
	require.NoError(t, SaveWorkingCopy(copyPath, data))
	info, err := os.Stat(copyPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())

	want := *working
	want.EnrollToken, want.Restored = "", true
	for name, content := range map[string]string{
		"unknown key":   "server_url: https://nocert.example\nallow_network_scam: false\n",
		"broken yaml":   "server_url: [",
		"invalid value": "server_url: http://nocert.example\n",
		"empty":         "",
	} {
		t.Run(name, func(t *testing.T) {
			write(content)
			got, rejected, err := LoadOrRestore(path, copyPath)
			require.NoError(t, err)
			require.Error(t, rejected)
			require.Equal(t, &want, got)
		})
	}
	require.NoError(t, os.Remove(path))
	got, rejected, err := LoadOrRestore(path, copyPath)
	require.NoError(t, err)
	require.ErrorIs(t, rejected, os.ErrNotExist)
	require.Equal(t, &want, got)
}

func TestRejectedFileWithoutUsableCopyFails(t *testing.T) {
	dir := t.TempDir()
	path, copyPath := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "copy.yaml")
	require.NoError(t, os.WriteFile(path, []byte("server_url: http://nocert.example\n"), 0600))

	for _, missing := range []string{"", copyPath} {
		_, _, err := LoadOrRestore(path, missing)
		require.ErrorContains(t, err, "server_url must use https")
	}
	require.NoError(t, os.WriteFile(copyPath, []byte("unknown_key: 1\n"), 0600))
	_, _, err := LoadOrRestore(path, copyPath)
	require.ErrorContains(t, err, "server_url must use https")
	require.ErrorContains(t, err, "unknown_key")
}

func TestSaveWorkingCopyKeepsThePreviousOneOnFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Join(target, "occupied"), 0700))
	require.Error(t, SaveWorkingCopy(target, []byte("x")))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the temporary file is removed")
}
