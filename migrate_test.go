package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func seedLegacyVault(t *testing.T, client *fake.Clientset, cfg Config, tree *VaultTree, identity *age.X25519Identity) []byte {
	t.Helper()
	plaintext, err := json.Marshal(tree)
	require.NoError(t, err)

	var buf bytes.Buffer
	writer, err := age.Encrypt(&buf, identity.Recipient())
	require.NoError(t, err)
	_, err = writer.Write(plaintext)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	_, err = client.CoreV1().Secrets(cfg.VaultNamespace).Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: cfg.VaultSecretName},
		Data:       map[string][]byte{"vault.enc": buf.Bytes()},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	return buf.Bytes()
}

func TestPQMigration(t *testing.T) {
	ctx := context.Background()
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	client := fake.NewSimpleClientset()

	legacyKey, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	tree := &VaultTree{Nodes: map[string]*VaultNode{
		"/db":      {IsFolder: true},
		"/db/pass": {Value: "shhh"},
	}}
	oldCiphertext := seedLegacyVault(t, client, cfg, tree, legacyKey)

	out := filepath.Join(t.TempDir(), "pq-key.txt")
	require.NoError(t, runPQMigration(ctx, cfg, client, &EnvKeyProvider{Key: legacyKey.String()}, out))

	info, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// The new key must unlock the migrated vault through the normal server path.
	newKey, err := os.ReadFile(out)
	require.NoError(t, err)
	mgr := NewVaultManager(cfg, client, nil)
	require.NoError(t, mgr.Unlock(ctx, string(newKey)))
	loaded, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	assert.Equal(t, tree, loaded)

	// The legacy key must no longer decrypt the stored vault.
	sec, err := client.CoreV1().Secrets(cfg.VaultNamespace).Get(ctx, cfg.VaultSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.NotEqual(t, oldCiphertext, sec.Data["vault.enc"])
	_, err = age.Decrypt(bytes.NewReader(sec.Data["vault.enc"]), legacyKey)
	require.Error(t, err)
	header, err := age.ExtractHeader(bytes.NewReader(sec.Data["vault.enc"]))
	require.NoError(t, err)
	assert.Contains(t, string(header), "mlkem768x25519")

	// An existing output file is never overwritten.
	err = runPQMigration(ctx, cfg, client, &EnvKeyProvider{Key: legacyKey.String()}, out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to overwrite")
}

func TestPQMigrationRejectsPostQuantumKey(t *testing.T) {
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	key, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	err = runPQMigration(t.Context(), cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: key.String()}, filepath.Join(t.TempDir(), "pq-key.txt"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "migration is not needed")
}

func TestUnlockRejectsLegacyMasterKey(t *testing.T) {
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	legacyKey, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), nil)
	err = mgr.Unlock(t.Context(), legacyKey.String())
	require.ErrorIs(t, err, ErrLegacyMasterKey)
	assert.Contains(t, err.Error(), "migrate-pq")
}
