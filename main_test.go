package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	stdlibruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

// Helper: Generate a throwaway age key for testing
func generateTestMasterKey(tb testing.TB) string {
	identity, err := age.GenerateHybridIdentity()
	require.NoError(tb, err)
	return identity.String()
}

func getTestLogger() *slog.Logger {
	// Discard logs during tests to keep output clean
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestVaultManager_EncryptAndLoad(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		MasterKey:       generateTestMasterKey(t),
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}

	// Use the EnvKeyProvider to mock passing the key, which auto-unlocks the manager
	keyProvider := &EnvKeyProvider{Key: cfg.MasterKey}
	mgr := NewVaultManager(cfg, fakeClient, keyProvider)

	// Verify the vault is unlocked
	require.False(t, mgr.IsLocked(), "Vault should be unlocked via the keyProvider")

	// 1. Loading an empty/non-existent vault should return an empty tree, not an error
	emptyTree, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	require.NotNil(t, emptyTree)
	require.Empty(t, emptyTree.Nodes)

	// 2. Populate the tree and save it
	tree := &VaultTree{
		Nodes: map[string]*VaultNode{
			"/test/secret": {
				Value: "my-super-secret",
			},
		},
	}
	err = mgr.EncryptAndSave(ctx, tree)
	require.NoError(t, err)

	// 3. Verify it was actually written to the fake K8s client
	k8sSecret, err := fakeClient.CoreV1().Secrets(cfg.VaultNamespace).Get(ctx, cfg.VaultSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Contains(t, k8sSecret.Data, "vault.enc")
	require.NotContains(t, string(k8sSecret.Data["vault.enc"]), "my-super-secret", "The K8s secret should be encrypted, plaintext must not be visible!")

	// 4. Load it back and verify contents
	loadedTree, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	require.Contains(t, loadedTree.Nodes, "/test/secret")
	assert.Equal(t, "my-super-secret", loadedTree.Nodes["/test/secret"].Value)
}

func TestProviderServer_Mount(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		MasterKey:       generateTestMasterKey(t),
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}

	keyProvider := &EnvKeyProvider{Key: cfg.MasterKey}
	mgr := NewVaultManager(cfg, fakeClient, keyProvider)
	require.False(t, mgr.IsLocked(), "Vault should be unlocked")

	// Setup ProviderServer
	server := &ProviderServer{
		manager:              mgr,
		logger:               getTestLogger(),
		allowUnauthenticated: true,
	}

	// Setup Vault Data
	tree := &VaultTree{
		Nodes: map[string]*VaultNode{
			"/db/pass": {
				Value: "db-secret-value",
			},
			"/api/key": {
				Value: "api-secret-value",
			},
		},
	}
	require.NoError(t, mgr.EncryptAndSave(ctx, tree))

	// Helper to generate a mount request
	makeMountReq := func(ns, sa, secretsConfig string) *v1alpha1.MountRequest {
		attrs := map[string]string{
			"csi.storage.k8s.io/pod.namespace":       ns,
			"csi.storage.k8s.io/serviceAccount.name": sa,
			"secrets":                                secretsConfig,
		}
		attrBytes, _ := json.Marshal(attrs)
		return &v1alpha1.MountRequest{Attributes: string(attrBytes)}
	}

	tests := []struct {
		name          string
		req           *v1alpha1.MountRequest
		expectErr     bool
		errContains   string
		expectedFiles map[string]string
	}{
		{
			name:      "Successful mount single secret",
			req:       makeMountReq("prod", "app", "db-password=/db/pass"),
			expectErr: false,
			expectedFiles: map[string]string{
				"db-password": "db-secret-value",
			},
		},
		{
			name:      "Successful mount multiple secrets with spaces",
			req:       makeMountReq("prod", "app", " db-password = /db/pass , api-key = /api/key "),
			expectErr: false,
			expectedFiles: map[string]string{
				"db-password": "db-secret-value",
				"api-key":     "api-secret-value",
			},
		},
		{
			name:        "Missing secret in vault",
			req:         makeMountReq("prod", "app", "missing=/does/not/exist"),
			expectErr:   true,
			errContains: "not found in vault",
		},
		{
			name: "Malformed attributes JSON",
			req: &v1alpha1.MountRequest{
				Attributes: "invalid-json",
			},
			expectErr:   true,
			errContains: "failed to unmarshal attributes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := server.Mount(ctx, tt.req)

			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Nil(t, resp)
			} else {
				require.NoError(t, err)
				require.NotNil(t, resp)
				assert.Len(t, resp.Files, len(tt.expectedFiles))

				// Verify mounted files match expected
				filesMap := make(map[string]string)
				for _, f := range resp.Files {
					filesMap[f.Path] = string(f.Contents)
				}
				for expectedName, expectedVal := range tt.expectedFiles {
					assert.Equal(t, expectedVal, filesMap[expectedName])
				}
			}
		})
	}
}

func TestProviderServer_Version(t *testing.T) {
	server := &ProviderServer{logger: getTestLogger()}
	resp, err := server.Version(context.Background(), &v1alpha1.VersionRequest{})
	require.NoError(t, err)
	assert.Equal(t, "v1alpha1", resp.Version)
	assert.Equal(t, "csi-secret-age-provider", resp.RuntimeName)
}

func TestVaultManager_LockedState(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}

	// 1. Initialize without a key provider (simulating missing key)
	mgr := NewVaultManager(cfg, fakeClient, nil)
	require.True(t, mgr.IsLocked())

	// 2. Trying to decrypt while locked should fail
	_, err := mgr.LoadAndDecrypt(ctx)
	require.ErrorIs(t, err, ErrVaultLocked)

	// 3. Trying to encrypt while locked should fail
	err = mgr.EncryptAndSave(ctx, &VaultTree{})
	require.ErrorIs(t, err, ErrVaultLocked)

	// 4. Unlock with a valid key
	masterKey := generateTestMasterKey(t)
	err = mgr.Unlock(ctx, masterKey)
	require.NoError(t, err)
	require.False(t, mgr.IsLocked())

	// 5. Operations should now succeed
	tree, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	require.NotNil(t, tree)
}

// TestUnlockWithKeygenFileFormat is a regression test for the case where the
// master key is provided as a full age-keygen file (with "# created" /
// "# public key" comment headers) rather than a bare AGE-SECRET-KEY-PQ-1 line.
// KMS and file-backed providers commonly return this format; Unlock must
// tolerate it instead of failing with "malformed secret key".
func TestUnlockWithKeygenFileFormat(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}

	identity, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	// Reproduce the exact format emitted by `age-keygen`.
	keygenFile := fmt.Sprintf(
		"# created: 2026-06-22T16:08:32-04:00\n# public key: %s\n%s\n",
		identity.Recipient().String(),
		identity.String(),
	)

	mgr := NewVaultManager(cfg, fakeClient, nil)
	require.True(t, mgr.IsLocked())

	err = mgr.Unlock(ctx, keygenFile)
	require.NoError(t, err, "Unlock must accept a full age-keygen file")
	require.False(t, mgr.IsLocked())

	// Prove the parsed identity is the correct one by round-tripping the vault.
	tree := &VaultTree{Nodes: map[string]*VaultNode{
		"/secret": {Value: "shhh"},
	}}
	require.NoError(t, mgr.EncryptAndSave(ctx, tree))

	loaded, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	require.Equal(t, "shhh", loaded.Nodes["/secret"].Value)
}

func TestCheckPathConflict(t *testing.T) {
	tests := []struct {
		name      string
		tree      *VaultTree
		newPath   string
		isFolder  bool
		wantError string
	}{
		{
			name:    "no conflict empty tree",
			tree:    &VaultTree{Nodes: map[string]*VaultNode{}},
			newPath: "/nats/secret", isFolder: false,
			wantError: "",
		},
		{
			name: "conflict leaf already exists",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats/secret": {Value: "x", IsFolder: false},
			}},
			newPath: "/nats/secret", isFolder: true,
			wantError: "already exists as a secret",
		},
		{
			name: "conflict folder already exists",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats/secret": {IsFolder: true},
			}},
			newPath: "/nats/secret", isFolder: false,
			wantError: "already exists as a folder",
		},
		{
			name: "conflict leaf cannot have children",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats/secret": {Value: "x", IsFolder: false},
			}},
			newPath: "/nats", isFolder: false,
			wantError: "cannot have children",
		},
		{
			name: "conflict cannot create under leaf",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats": {Value: "x", IsFolder: false},
			}},
			newPath: "/nats/secret", isFolder: false,
			wantError: "under existing secret",
		},
		{
			name: "conflict cannot create folder under leaf",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats": {Value: "x", IsFolder: false},
			}},
			newPath: "/nats/secret", isFolder: true,
			wantError: "under existing secret",
		},
		{
			name: "allowed folder can have children",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats/secret": {Value: "x", IsFolder: false},
			}},
			newPath: "/nats", isFolder: true,
			wantError: "",
		},
		{
			name: "allowed update same type",
			tree: &VaultTree{Nodes: map[string]*VaultNode{
				"/nats/secret": {Value: "x", IsFolder: false},
			}},
			newPath: "/nats/secret", isFolder: false,
			wantError: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkPathConflict(tt.tree, tt.newPath, tt.isFolder)
			if tt.wantError == "" {
				assert.Empty(t, got)
			} else {
				assert.Contains(t, got, tt.wantError)
			}
		})
	}
}

func TestMatchPermission(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		{"exact match", "/nats/secret", "/nats/secret", true},
		{"exact mismatch", "/nats/secret", "/nats/other", false},
		{"wildcard prefix exact", "/nats/*", "/nats", true},
		{"wildcard subpath", "/nats/*", "/nats/secret", true},
		{"wildcard deep subpath", "/nats/*", "/nats/a/b/c", true},
		{"wildcard mismatch", "/nats/*", "/natsx", false},
		{"wildcard sibling", "/nats/*", "/postgres/secret", false},
		{"root wildcard everything", "/*", "/anything", true},
		{"root wildcard root", "/*", "/", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchPermission(tt.pattern, tt.path)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPermissionManager_Load(t *testing.T) {
	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	content := `
admin_users:
  - userH
user_permissions:
  userA:
    - "/nats/*"
    - "/postgresql/*"
  userB:
    - "/app/*"
`
	require.NoError(t, os.WriteFile(permPath, []byte(content), 0644))

	// No JWT key source is required when header-based auth is used.
	pm, err := NewPermissionManager(permPath, "", "sub")
	require.NoError(t, err)

	_, err = pm.ValidateJWT("any-token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "JWT validation is not configured")

	// Generate a throwaway RSA key for the test
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	pm, err = NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	userA := pm.GetUserPermissions("userA")
	require.NotNil(t, userA)
	assert.False(t, userA.isAdmin)
	assert.True(t, userA.CanRead("/nats/secret"))
	assert.True(t, userA.CanRead("/postgresql/db"))
	assert.False(t, userA.CanRead("/app/key"))

	userB := pm.GetUserPermissions("userB")
	require.NotNil(t, userB)
	assert.True(t, userB.CanRead("/app/key"))

	admin := pm.GetUserPermissions("userH")
	require.NotNil(t, admin)
	assert.True(t, admin.isAdmin)
	assert.True(t, admin.CanRead("/anything"))
	assert.True(t, admin.CanExport())
	assert.True(t, admin.CanWrite("/anything"))

	unknown := pm.GetUserPermissions("unknown")
	require.NotNil(t, unknown)
	assert.False(t, unknown.CanRead("/nats/secret"))
}

func TestPermissionManager_Watch(t *testing.T) {
	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	content := `
admin_users:
  - userH
user_permissions:
  userA:
    - "/nats/*"
`
	require.NoError(t, os.WriteFile(permPath, []byte(content), 0644))

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	assert.True(t, pm.GetUserPermissions("userA").CanRead("/nats/secret"))
	assert.False(t, pm.GetUserPermissions("userB").CanRead("/app/key"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- pm.Watch(ctx, getTestLogger())
	}()

	// Give the watcher time to initialize before modifying the file.
	time.Sleep(100 * time.Millisecond)

	updated := `
admin_users:
  - userH
user_permissions:
  userB:
    - "/app/*"
`
	require.NoError(t, os.WriteFile(permPath, []byte(updated), 0644))

	require.Eventually(t, func() bool {
		return pm.GetUserPermissions("userB").CanRead("/app/key")
	}, 2*time.Second, 50*time.Millisecond)

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not return after context cancellation")
	}
}

func TestPermissionManager_Watch_KubernetesConfigMapSymlink(t *testing.T) {
	if stdlibruntime.GOOS != "linux" {
		t.Skip("Kubernetes ConfigMap inotify behaviour is Linux-specific")
	}

	tmpDir := t.TempDir()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	// Simulate Kubernetes AtomicWriter layout:
	//   perm.yaml -> ..data/perm.yaml
	//   ..data -> ..2022_..._v1/
	//   ..2022_..._v1/perm.yaml (real file)
	v1Dir := filepath.Join(tmpDir, "..2022_09_22_15_29_04.2914482033")
	require.NoError(t, os.Mkdir(v1Dir, 0755))
	v1Content := `
user_permissions:
  userA:
    - "/nats/*"
`
	require.NoError(t, os.WriteFile(filepath.Join(v1Dir, "perm.yaml"), []byte(v1Content), 0644))
	require.NoError(t, os.Symlink(filepath.Base(v1Dir), filepath.Join(tmpDir, "..data")))
	require.NoError(t, os.Symlink(filepath.Join("..data", "perm.yaml"), filepath.Join(tmpDir, "perm.yaml")))

	permPath := filepath.Join(tmpDir, "perm.yaml")
	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	assert.True(t, pm.GetUserPermissions("userA").CanRead("/nats/secret"))
	assert.False(t, pm.GetUserPermissions("userB").CanRead("/app/key"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- pm.Watch(ctx, getTestLogger())
	}()

	// Give the watcher time to initialize before modifying the file.
	time.Sleep(100 * time.Millisecond)

	// Simulate a ConfigMap update: create a new timestamped directory, repoint
	// the ..data symlink, then remove the old timestamped directory.
	v2Dir := filepath.Join(tmpDir, "..2022_09_22_15_29_05.1234567890")
	require.NoError(t, os.Mkdir(v2Dir, 0755))
	v2Content := `
user_permissions:
  userB:
    - "/app/*"
`
	require.NoError(t, os.WriteFile(filepath.Join(v2Dir, "perm.yaml"), []byte(v2Content), 0644))
	require.NoError(t, os.Remove(filepath.Join(tmpDir, "..data")))
	require.NoError(t, os.Symlink(filepath.Base(v2Dir), filepath.Join(tmpDir, "..data")))
	require.NoError(t, os.RemoveAll(v1Dir))

	require.Eventually(t, func() bool {
		return pm.GetUserPermissions("userB").CanRead("/app/key")
	}, 2*time.Second, 50*time.Millisecond)

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not return after context cancellation")
	}
}

func TestPermissionManager_CanAccess(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	tests := []struct {
		name string
		yaml string
		ns   string
		sa   string
		path string
		want bool
	}{
		{
			name: "empty namespace_permissions denies all",
			yaml: `
user_permissions:
  userA:
    - "/nats/*"
`,
			ns: "staging", sa: "web", path: "/any/secret",
			want: false,
		},
		{
			name: "namespace matches pattern",
			yaml: `
namespace_permissions:
  staging:
    - "/staging/*"
`,
			ns: "staging", sa: "web", path: "/staging/db/pass",
			want: true,
		},
		{
			name: "namespace matches but path does not",
			yaml: `
namespace_permissions:
  staging:
    - "/staging/*"
`,
			ns: "staging", sa: "web", path: "/prod/secret",
			want: false,
		},
		{
			name: "namespace not in config is denied",
			yaml: `
namespace_permissions:
  staging:
    - "/staging/*"
`,
			ns: "prod", sa: "app", path: "/any/secret",
			want: false,
		},
		{
			name: "namespace and sa match pattern",
			yaml: `
namespace_permissions:
  staging/web:
    - "/staging/web/*"
`,
			ns: "staging", sa: "web", path: "/staging/web/key",
			want: true,
		},
		{
			name: "sa-specific restriction takes precedence over namespace",
			yaml: `
namespace_permissions:
  staging:
    - "/staging/*"
  staging/db:
    - "/staging/db/*"
`,
			ns: "staging", sa: "db", path: "/staging/app/secret",
			want: false,
		},
		{
			name: "sa-specific allows when namespace would also match",
			yaml: `
namespace_permissions:
  staging/db:
    - "/staging/db/*"
`,
			ns: "staging", sa: "db", path: "/staging/db/pass",
			want: true,
		},
		{
			name: "nil PermissionManager denies all",
			ns:   "staging", sa: "web", path: "/any/secret",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pm *PermissionManager
			if tt.yaml != "" {
				permPath := filepath.Join(t.TempDir(), "perm.yaml")
				require.NoError(t, os.WriteFile(permPath, []byte(tt.yaml), 0644))
				pm, err = NewPermissionManager(permPath, string(pubKeyPEM), "sub")
				require.NoError(t, err)
			}
			got := pm.CanAccess(tt.ns, tt.sa, tt.path)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestProviderServer_Mount_NamespacePermissions(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		MasterKey:       generateTestMasterKey(t),
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}

	keyProvider := &EnvKeyProvider{Key: cfg.MasterKey}
	mgr := NewVaultManager(cfg, fakeClient, keyProvider)
	require.False(t, mgr.IsLocked())

	tree := &VaultTree{
		Nodes: map[string]*VaultNode{
			"/staging/db/pass": {
				Value: "staging-db-secret",
			},
			"/prod/api/key": {
				Value: "prod-api-secret",
			},
		},
	}
	require.NoError(t, mgr.EncryptAndSave(ctx, tree))

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	permPath := filepath.Join(t.TempDir(), "perm.yaml")
	permYAML := `
namespace_permissions:
  staging:
    - "/staging/*"
  prod/web:
    - "/prod/web/*"
`
	require.NoError(t, os.WriteFile(permPath, []byte(permYAML), 0644))
	permMgr, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	server := &ProviderServer{
		manager: mgr,
		permMgr: permMgr,
		logger:  getTestLogger(),
	}

	makeMountReq := func(ns, sa, secretsConfig string) *v1alpha1.MountRequest {
		attrs := map[string]string{
			"csi.storage.k8s.io/pod.namespace":       ns,
			"csi.storage.k8s.io/serviceAccount.name": sa,
			"secrets":                                secretsConfig,
		}
		attrBytes, _ := json.Marshal(attrs)
		return &v1alpha1.MountRequest{Attributes: string(attrBytes)}
	}

	tests := []struct {
		name        string
		req         *v1alpha1.MountRequest
		expectErr   bool
		errContains string
	}{
		{
			name:      "staging namespace can read staging secrets",
			req:       makeMountReq("staging", "any", "db=/staging/db/pass"),
			expectErr: false,
		},
		{
			name:        "staging namespace denied from prod secrets",
			req:         makeMountReq("staging", "any", "key=/prod/api/key"),
			expectErr:   true,
			errContains: "access denied to path /prod/api/key",
		},
		{
			name:        "prod/web SA denied from staging secrets",
			req:         makeMountReq("prod", "web", "db=/staging/db/pass"),
			expectErr:   true,
			errContains: "access denied to path /staging/db/pass",
		},
		{
			name:        "unlisted namespace is denied",
			req:         makeMountReq("dev", "any", "db=/staging/db/pass"),
			expectErr:   true,
			errContains: "access denied to path /staging/db/pass",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := server.Mount(ctx, tt.req)
			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Nil(t, resp)
			} else {
				require.NoError(t, err)
				require.NotNil(t, resp)
			}
		})
	}
}

func TestPermissionManager_ValidateJWT(t *testing.T) {
	// Generate RSA key pair
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - userH\n"), 0644))

	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	// Valid token
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "userH",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	tokenString, err := token.SignedString(privateKey)
	require.NoError(t, err)

	username, err := pm.ValidateJWT(tokenString)
	require.NoError(t, err)
	assert.Equal(t, "userH", username)

	// Invalid token (wrong key)
	badPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	badToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "userH",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	badTokenString, err := badToken.SignedString(badPrivateKey)
	require.NoError(t, err)

	_, err = pm.ValidateJWT(badTokenString)
	require.Error(t, err)

	// Missing claim
	noSubToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	noSubTokenString, err := noSubToken.SignedString(privateKey)
	require.NoError(t, err)

	_, err = pm.ValidateJWT(noSubTokenString)
	require.Error(t, err)
}

// helper to build a minimal JWKS JSON document from an RSA public key.
func generateTestJWKS(t testing.TB, privateKey *rsa.PrivateKey, kid string) string {
	t.Helper()
	n := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.PublicKey.E)).Bytes())
	jwks := map[string]any{
		"keys": []map[string]any{
			{"kty": "RSA", "kid": kid, "n": n, "e": e, "alg": "RS256", "use": "sig"},
		},
	}
	b, err := json.Marshal(jwks)
	require.NoError(t, err)
	return string(b)
}

// testJWKSAudience is the audience required when validating via a JWKS URL.
const testJWKSAudience = "test-client-id"

func signTestTokenWithKID(tb testing.TB, privateKey *rsa.PrivateKey, kid, user string) string {
	tb.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": user,
		"aud": testJWKSAudience,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = kid
	signed, err := token.SignedString(privateKey)
	require.NoError(tb, err)
	return signed
}

func TestPermissionManager_ValidateJWT_StaticJWKS(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - userH\n"), 0644))

	jwksJSON := generateTestJWKS(t, privateKey, "key1")
	pm, err := NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{JWKSJSON: jwksJSON}, "sub")
	require.NoError(t, err)

	validToken := signTestTokenWithKID(t, privateKey, "key1", "userH")
	username, err := pm.ValidateJWT(validToken)
	require.NoError(t, err)
	assert.Equal(t, "userH", username)

	// Token signed with an unknown kid should be rejected.
	unknownKIDToken := signTestTokenWithKID(t, privateKey, "unknown", "userH")
	_, err = pm.ValidateJWT(unknownKIDToken)
	require.Error(t, err)

	// Token without a kid should be rejected.
	noKIDToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "userH",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	noKIDTokenString, err := noKIDToken.SignedString(privateKey)
	require.NoError(t, err)
	_, err = pm.ValidateJWT(noKIDTokenString)
	require.Error(t, err)
}

func TestPermissionManager_ValidateJWT_JWKSURL(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksJSON := generateTestJWKS(t, privateKey, "rotatable")

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(jwksJSON))
	}))
	defer server.Close()

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - userH\n"), 0644))

	pm, err := NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{
		JWKSURL:         server.URL,
		Audience:        testJWKSAudience,
		RefreshInterval: time.Hour, // long TTL to test caching
	}, "sub")
	require.NoError(t, err)

	validToken := signTestTokenWithKID(t, privateKey, "rotatable", "userH")

	username, err := pm.ValidateJWT(validToken)
	require.NoError(t, err)
	assert.Equal(t, "userH", username)

	// A second validation should hit the in-memory cache, not the server.
	_, err = pm.ValidateJWT(validToken)
	require.NoError(t, err)
	assert.Equal(t, 1, requests, "expected JWKS to be fetched exactly once within the cache TTL")

	// With a zero TTL, every validation should refetch.
	pmNoCache, err := NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{
		JWKSURL:         server.URL,
		Audience:        testJWKSAudience,
		RefreshInterval: 0,
	}, "sub")
	require.NoError(t, err)

	requestsBefore := requests
	_, err = pmNoCache.ValidateJWT(validToken)
	require.NoError(t, err)
	_, err = pmNoCache.ValidateJWT(validToken)
	require.NoError(t, err)
	assert.Equal(t, requestsBefore+2, requests, "expected a refetch per validation with zero TTL")
}

func TestPermissionManager_ValidateJWT_AudienceIssuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - alice\n"), 0644))

	pm, err := NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{
		PublicKeyPEM: string(pubKeyPEM),
		Audience:     "387398432539-xxx.apps.googleusercontent.com",
		Issuer:       "https://accounts.google.com",
	}, "sub")
	require.NoError(t, err)

	makeToken := func(aud, iss string) string {
		claims := jwt.MapClaims{
			"sub": "alice",
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		if aud != "" {
			claims["aud"] = aud
		}
		if iss != "" {
			claims["iss"] = iss
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		signed, err := token.SignedString(privateKey)
		require.NoError(t, err)
		return signed
	}

	// Valid Google-style token.
	valid := makeToken("387398432539-xxx.apps.googleusercontent.com", "https://accounts.google.com")
	username, err := pm.ValidateJWT(valid)
	require.NoError(t, err)
	assert.Equal(t, "alice", username)

	// Wrong audience.
	_, err = pm.ValidateJWT(makeToken("other-client-id", "https://accounts.google.com"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid audience")

	// Wrong issuer.
	_, err = pm.ValidateJWT(makeToken("387398432539-xxx.apps.googleusercontent.com", "https://malicious.example.com"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid issuer")

	// Missing audience/issuer.
	_, err = pm.ValidateJWT(makeToken("", ""))
	require.Error(t, err)

	// Audience as an array containing the expected value should be accepted.
	arrAudToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "alice",
		"aud": []string{"other-client-id", "387398432539-xxx.apps.googleusercontent.com"},
		"iss": "https://accounts.google.com",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	arrAudTokenString, err := arrAudToken.SignedString(privateKey)
	require.NoError(t, err)
	username, err = pm.ValidateJWT(arrAudTokenString)
	require.NoError(t, err)
	assert.Equal(t, "alice", username)
}

func TestPermissionManager_JWTKeyConfigConflicts(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})
	jwksJSON := generateTestJWKS(t, privateKey, "key1")

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - userH\n"), 0644))

	_, err = NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{
		PublicKeyPEM: string(pubKeyPEM),
		JWKSURL:      "http://example.com/jwks",
	}, "sub")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only one JWT key source")

	_, err = NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{
		PublicKeyPEM: string(pubKeyPEM),
		JWKSJSON:     jwksJSON,
	}, "sub")
	require.Error(t, err)

	// Empty JWT key config is allowed when authentication is handled by a
	// trusted upstream proxy via header-based auth.
	pmHeader, err := NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{}, "sub")
	require.NoError(t, err)
	_, err = pmHeader.ValidateJWT("any-token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "JWT validation is not configured")
}

// buildBenchmarkTree creates a tree with n nodes, each node is a leaf with a 64-byte secret.
func buildBenchmarkTree(n int) *VaultTree {
	tree := &VaultTree{Nodes: make(map[string]*VaultNode, n)}
	for i := 0; i < n; i++ {
		path := fmt.Sprintf("/app/%d/secret", i)
		tree.Nodes[path] = &VaultNode{
			Value: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		}
	}
	return tree
}

func BenchmarkVaultManager_LoadAndDecrypt_Small(b *testing.B) {
	ctx := context.Background()
	masterKey := generateTestMasterKey(b)
	cfg := Config{MasterKey: masterKey, VaultSecretName: "bench-vault", VaultNamespace: "kube-system"}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: masterKey})

	require.NoError(b, mgr.EncryptAndSave(ctx, buildBenchmarkTree(10)))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := mgr.LoadAndDecrypt(ctx)
		require.NoError(b, err)
	}
}

func BenchmarkVaultManager_LoadAndDecrypt_Medium(b *testing.B) {
	ctx := context.Background()
	masterKey := generateTestMasterKey(b)
	cfg := Config{MasterKey: masterKey, VaultSecretName: "bench-vault", VaultNamespace: "kube-system"}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: masterKey})

	require.NoError(b, mgr.EncryptAndSave(ctx, buildBenchmarkTree(100)))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := mgr.LoadAndDecrypt(ctx)
		require.NoError(b, err)
	}
}

func BenchmarkVaultManager_LoadAndDecrypt_Large(b *testing.B) {
	ctx := context.Background()
	masterKey := generateTestMasterKey(b)
	cfg := Config{MasterKey: masterKey, VaultSecretName: "bench-vault", VaultNamespace: "kube-system"}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: masterKey})

	require.NoError(b, mgr.EncryptAndSave(ctx, buildBenchmarkTree(1000)))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := mgr.LoadAndDecrypt(ctx)
		require.NoError(b, err)
	}
}

func BenchmarkProviderServer_Mount(b *testing.B) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	masterKey := generateTestMasterKey(b)
	cfg := Config{MasterKey: masterKey, VaultSecretName: "bench-vault", VaultNamespace: "kube-system"}
	mgr := NewVaultManager(cfg, fakeClient, &EnvKeyProvider{Key: masterKey})

	require.NoError(b, mgr.EncryptAndSave(ctx, buildBenchmarkTree(100)))

	server := &ProviderServer{manager: mgr, logger: getTestLogger(), allowUnauthenticated: true}
	req := &v1alpha1.MountRequest{
		Attributes: func() string {
			attrs := map[string]string{
				"csi.storage.k8s.io/pod.namespace":       "prod",
				"csi.storage.k8s.io/serviceAccount.name": "app",
				"secrets":                                "secret0=/app/0/secret",
			}
			b, _ := json.Marshal(attrs)
			return string(b)
		}(),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := server.Mount(ctx, req)
		require.NoError(b, err)
	}
}

func TestVaultManager_UpdateVault(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		MasterKey:       generateTestMasterKey(t),
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}
	keyProvider := &EnvKeyProvider{Key: cfg.MasterKey}
	mgr := NewVaultManager(cfg, fakeClient, keyProvider)
	require.False(t, mgr.IsLocked())

	// Initial update should create the secret
	err := mgr.UpdateVault(ctx, func(tree *VaultTree) error {
		tree.Nodes["/db/pass"] = &VaultNode{
			Value: "secret",
		}
		return nil
	})
	require.NoError(t, err)

	loaded, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	assert.Equal(t, "secret", loaded.Nodes["/db/pass"].Value)

	// Second update should modify
	err = mgr.UpdateVault(ctx, func(tree *VaultTree) error {
		tree.Nodes["/db/pass"].Value = "updated"
		return nil
	})
	require.NoError(t, err)

	loaded, err = mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	assert.Equal(t, "updated", loaded.Nodes["/db/pass"].Value)
}

func TestVaultManager_UpdateVault_Conflict(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{
		MasterKey:       generateTestMasterKey(t),
		VaultSecretName: "test-vault",
		VaultNamespace:  "kube-system",
	}
	keyProvider := &EnvKeyProvider{Key: cfg.MasterKey}
	mgr := NewVaultManager(cfg, fakeClient, keyProvider)
	require.False(t, mgr.IsLocked())

	// Prepopulate
	tree := &VaultTree{Nodes: map[string]*VaultNode{
		"/db/pass": {Value: "initial"},
	}}
	require.NoError(t, mgr.EncryptAndSave(ctx, tree))

	// Inject a conflict on the first update attempt
	conflictCount := 0
	fakeClient.PrependReactor("update", "secrets", func(action k8stesting.Action) (handled bool, ret runtime.Object, err error) {
		if conflictCount == 0 {
			conflictCount++
			return true, nil, k8serrors.NewConflict(corev1.Resource("secrets"), cfg.VaultSecretName, errors.New("simulated conflict"))
		}
		return false, nil, nil
	})

	err := mgr.UpdateVault(ctx, func(tree *VaultTree) error {
		tree.Nodes["/db/pass"].Value = "updated-after-conflict"
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 1, conflictCount, "expected one conflict to be simulated")

	loaded, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	assert.Equal(t, "updated-after-conflict", loaded.Nodes["/db/pass"].Value)
}

func TestResolveSecretValue(t *testing.T) {
	tmpDir := t.TempDir()

	keyFile := filepath.Join(tmpDir, "master.key")
	require.NoError(t, os.WriteFile(keyFile, []byte("  AGE-SECRET-KEY-FROM-FILE  \n"), 0600))

	tests := []struct {
		name     string
		inline   string
		filePath string
		want     string
		wantErr  bool
	}{
		{
			name:   "inline only",
			inline: "inline-value",
			want:   "inline-value",
		},
		{
			name:     "file only",
			filePath: keyFile,
			want:     "AGE-SECRET-KEY-FROM-FILE",
		},
		{
			name:     "file takes precedence over inline",
			inline:   "inline-value",
			filePath: keyFile,
			want:     "AGE-SECRET-KEY-FROM-FILE",
		},
		{
			name:     "both empty",
			inline:   "",
			filePath: "",
			want:     "",
		},
		{
			name:     "file not found",
			filePath: filepath.Join(tmpDir, "nonexistent"),
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveSecretValue(tt.inline, tt.filePath)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestConfig_ResolveSecrets(t *testing.T) {
	tmpDir := t.TempDir()

	masterKeyFile := filepath.Join(tmpDir, "master.key")
	require.NoError(t, os.WriteFile(masterKeyFile, []byte("AGE-SECRET-KEY-MASTER\n"), 0600))

	kmsFile := filepath.Join(tmpDir, "kms.ct")
	require.NoError(t, os.WriteFile(kmsFile, []byte("base64-kms-ciphertext\n"), 0600))

	gcpKeyFile := filepath.Join(tmpDir, "gcp-keyname")
	require.NoError(t, os.WriteFile(gcpKeyFile, []byte("projects/p/locations/l/keyRings/kr/cryptoKeys/ck\n"), 0600))

	gcpCtFile := filepath.Join(tmpDir, "gcp.ct")
	require.NoError(t, os.WriteFile(gcpCtFile, []byte("base64-gcp-ciphertext\n"), 0600))

	jwtFile := filepath.Join(tmpDir, "jwt.pem")
	require.NoError(t, os.WriteFile(jwtFile, []byte("-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n"), 0600))

	cfg := Config{
		MasterKeyFile:        masterKeyFile,
		KMSCiphertextFile:    kmsFile,
		GCPKMSKeyNameFile:    gcpKeyFile,
		GCPKMSCiphertextFile: gcpCtFile,
		JWTPublicKeyFile:     jwtFile,
	}
	require.NoError(t, cfg.ResolveSecrets())

	assert.Equal(t, "AGE-SECRET-KEY-MASTER", cfg.MasterKey)
	assert.Equal(t, "base64-kms-ciphertext", cfg.KMSCiphertext)
	assert.Equal(t, "projects/p/locations/l/keyRings/kr/cryptoKeys/ck", cfg.GCPKMSKeyName)
	assert.Equal(t, "base64-gcp-ciphertext", cfg.GCPKMSCiphertext)
	assert.Contains(t, cfg.JWTPublicKey, "BEGIN PUBLIC KEY")

	// JWKS file resolution
	jwksFile := filepath.Join(tmpDir, "jwks.json")
	require.NoError(t, os.WriteFile(jwksFile, []byte(`{"keys":[{"kty":"RSA","kid":"k1","n":"abc","e":"AQAB","alg":"RS256"}]}`), 0600))
	cfgJWKS := Config{JWTJWKSFile: jwksFile}
	require.NoError(t, cfgJWKS.ResolveSecrets())
	assert.Contains(t, cfgJWKS.JWTJWKS, "keys")

	cfg2 := Config{
		MasterKey:     "inline-key",
		KMSCiphertext: "inline-ct",
	}
	require.NoError(t, cfg2.ResolveSecrets())
	assert.Equal(t, "inline-key", cfg2.MasterKey)
	assert.Equal(t, "inline-ct", cfg2.KMSCiphertext)

	cfg3 := Config{
		MasterKeyFile: filepath.Join(tmpDir, "missing"),
	}
	require.Error(t, cfg3.ResolveSecrets())
}

func TestWithAuth_JWTUserHeader(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - header-admin\nuser_permissions:\n  header-user:\n    - /secrets/*\n"), 0644))

	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	var seenUser string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := getUserPerms(r)
		require.NotNil(t, up)
		seenUser = up.username
		w.WriteHeader(http.StatusOK)
	})

	wrapped := withAuth(handler, pm, getTestLogger(), "X-Forwarded-User", "", "", false)

	// Header auth succeeds for a regular user.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-User", "header-user")
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "header-user", seenUser)

	// Header auth succeeds for an admin listed in the permissions file.
	seenUser = ""
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-User", "header-admin")
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "header-admin", seenUser)

	// Missing header returns 401.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestWithAuth_HeaderAdminOverride(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("user_permissions:\n  plain-user:\n    - /secrets/*\n"), 0644))

	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	var seenAdmin bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := getUserPerms(r)
		require.NotNil(t, up)
		seenAdmin = up.isAdmin
		w.WriteHeader(http.StatusOK)
	})

	wrapped := withAuth(handler, pm, getTestLogger(), "X-Forwarded-User", "X-Admin", "true", false)

	// Admin header marks a non-admin user as admin.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-User", "plain-user")
	req.Header.Set("X-Admin", "true")
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, seenAdmin)

	// Mismatched admin header keeps regular permissions.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-User", "plain-user")
	req.Header.Set("X-Admin", "false")
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.False(t, seenAdmin)

	// An empty admin value never grants admin, even when the header is absent.
	wrapped = withAuth(handler, pm, getTestLogger(), "X-Forwarded-User", "X-Admin", "", false)
	for _, adminHeader := range []string{"", "anything"} {
		seenAdmin = true
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-User", "plain-user")
		if adminHeader != "" {
			req.Header.Set("X-Admin", adminHeader)
		}
		rec = httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.False(t, seenAdmin, "admin header %q", adminHeader)
	}
}

func TestWithAuth_JWTTakesPrecedenceOverHeader(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	tmpDir := t.TempDir()
	permPath := filepath.Join(tmpDir, "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - jwt-user\n"), 0644))

	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "jwt-user",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	tokenString, err := token.SignedString(privateKey)
	require.NoError(t, err)

	var seenUser string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := getUserPerms(r)
		require.NotNil(t, up)
		seenUser = up.username
		w.WriteHeader(http.StatusOK)
	})

	wrapped := withAuth(handler, pm, getTestLogger(), "X-Forwarded-User", "", "", false)

	// Both headers present; JWT wins.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	req.Header.Set("X-Forwarded-User", "header-user")
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "jwt-user", seenUser)
}

func TestProviderServer_Mount_NoPermManagerDenies(t *testing.T) {
	ctx := context.Background()
	masterKey := generateTestMasterKey(t)
	cfg := Config{MasterKey: masterKey, VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: masterKey})
	require.NoError(t, mgr.EncryptAndSave(ctx, &VaultTree{Nodes: map[string]*VaultNode{"/db/pass": {Value: "v"}}}))

	attrs, _ := json.Marshal(map[string]string{
		"csi.storage.k8s.io/pod.namespace":       "prod",
		"csi.storage.k8s.io/serviceAccount.name": "app",
		"secrets":                                "p=/db/pass",
	})
	req := &v1alpha1.MountRequest{Attributes: string(attrs)}

	server := &ProviderServer{manager: mgr, logger: getTestLogger()}
	_, err := server.Mount(ctx, req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "access denied")

	server.allowUnauthenticated = true
	resp, err := server.Mount(ctx, req)
	require.NoError(t, err)
	require.Len(t, resp.Files, 1)
}

func TestWithAuth_NoPermManager(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name                 string
		allowUnauthenticated bool
		wantCode             int
	}{
		{"denied by default", false, http.StatusUnauthorized},
		{"allowed in dev mode", true, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrapped := withAuth(handler, nil, getTestLogger(), "", "", "", tt.allowUnauthenticated)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			assert.Equal(t, tt.wantCode, rec.Code)
		})
	}
}

func TestVaultManager_UnlockRejectsReplacementAndWrongKey(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	goodKey := generateTestMasterKey(t)
	otherKey := generateTestMasterKey(t)

	// Seed an existing vault encrypted with goodKey.
	seed := NewVaultManager(cfg, fakeClient, &EnvKeyProvider{Key: goodKey})
	require.NoError(t, seed.EncryptAndSave(ctx, &VaultTree{Nodes: map[string]*VaultNode{"/s": {Value: "v"}}}))

	// An already-unlocked vault refuses a new key, and keeps working.
	require.ErrorIs(t, seed.Unlock(ctx, otherKey), ErrVaultAlreadyUnlocked)
	_, err := seed.LoadAndDecrypt(ctx)
	require.NoError(t, err)

	// A locked vault refuses a key that cannot decrypt the stored vault.
	mgr := NewVaultManager(cfg, fakeClient, nil)
	err = mgr.Unlock(ctx, otherKey)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot decrypt existing vault")
	assert.True(t, mgr.IsLocked())

	// The correct key unlocks it.
	require.NoError(t, mgr.Unlock(ctx, goodKey))
	assert.False(t, mgr.IsLocked())
}

func TestUnlockHandler_RequiresAdmin(t *testing.T) {
	ctx := context.Background()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	permPath := filepath.Join(t.TempDir(), "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - admin\nuser_permissions:\n  plain-user:\n    - /secrets/*\n"), 0644))
	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system", JWTUserHeader: "X-Forwarded-User"}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), nil)
	handler, err := newAdminHandler(ctx, getTestLogger(), cfg, mgr, pm)
	require.NoError(t, err)

	unlock := func(user string) *httptest.ResponseRecorder {
		form := "master_key=" + url.QueryEscape(generateTestMasterKey(t))
		req := httptest.NewRequest(http.MethodPost, "/unlock", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-User", user)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	assert.Equal(t, http.StatusForbidden, unlock("plain-user").Code)
	assert.True(t, mgr.IsLocked())

	assert.Equal(t, http.StatusSeeOther, unlock("admin").Code)
	assert.False(t, mgr.IsLocked())

	// A second unlock, even by an admin, cannot replace the key.
	assert.Equal(t, http.StatusConflict, unlock("admin").Code)
}

func TestAdminHandler_CSRFProtection(t *testing.T) {
	ctx := context.Background()
	masterKey := generateTestMasterKey(t)
	cfg := Config{
		MasterKey:          masterKey,
		VaultSecretName:    "test-vault",
		VaultNamespace:     "kube-system",
		DevMode:            true,
		CSRFTrustedOrigins: []string{"https://vault.example.com"},
	}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: masterKey})
	handler, err := newAdminHandler(ctx, getTestLogger(), cfg, mgr, nil)
	require.NoError(t, err)

	tests := []struct {
		name     string
		headers  map[string]string
		wantCode int
	}{
		{"cross-site browser request", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"cross-origin Origin header", map[string]string{"Origin": "https://evil.example.com"}, http.StatusForbidden},
		{"same-origin browser request", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusSeeOther},
		{"trusted origin", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://vault.example.com"}, http.StatusSeeOther},
		{"non-browser client", nil, http.StatusSeeOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/update", strings.NewReader("path=/app/x&value=v"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, tt.wantCode, rec.Code)
			assert.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"))
		})
	}

	_, err = newAdminHandler(ctx, getTestLogger(), Config{CSRFTrustedOrigins: []string{"not a url"}}, mgr, nil)
	require.Error(t, err)
}

func TestPermissionManager_ValidateJWT_Hardening(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	permPath := filepath.Join(t.TempDir(), "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - alice@example.com\n"), 0644))

	sign := func(claims jwt.MapClaims) string {
		signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(privateKey)
		require.NoError(t, err)
		return signed
	}
	exp := time.Now().Add(time.Hour).Unix()

	t.Run("JWKS URL requires an audience", func(t *testing.T) {
		_, err := NewPermissionManagerWithJWTConfig(permPath, JWTKeyConfig{JWKSURL: "https://example.com/jwks"}, "sub")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "JWT_AUDIENCE is required")
	})

	t.Run("exp is required", func(t *testing.T) {
		pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
		require.NoError(t, err)
		_, err = pm.ValidateJWT(sign(jwt.MapClaims{"sub": "alice@example.com"}))
		require.Error(t, err)
		_, err = pm.ValidateJWT(sign(jwt.MapClaims{"sub": "alice@example.com", "exp": exp}))
		require.NoError(t, err)
	})

	t.Run("email claim must be verified", func(t *testing.T) {
		pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "email")
		require.NoError(t, err)
		tests := []struct {
			name     string
			verified any
			wantErr  bool
		}{
			{"missing", nil, true},
			{"false", false, true},
			{"string false", "false", true},
			{"true", true, false},
			{"string true", "true", false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				claims := jwt.MapClaims{"email": "alice@example.com", "exp": exp}
				if tt.verified != nil {
					claims["email_verified"] = tt.verified
				}
				username, err := pm.ValidateJWT(sign(claims))
				if tt.wantErr {
					require.Error(t, err)
					assert.Contains(t, err.Error(), "email is not verified")
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "alice@example.com", username)
			})
		}
	})
}

func TestMatchPermission_DotDotCannotEscapePrefix(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/app/x", true},
		{"/app/../admin/x", false},
		{"/app/./x", true},
		{"/app//x", true},
		{"/app/x/../../admin", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, matchPermission("/app/*", tt.path))
		})
	}

	up := &UserPermissions{username: "u", patterns: []string{"/app/*"}}
	assert.False(t, up.CanWrite("/app/../admin/x"))

	pm := &PermissionManager{namespacePermissions: map[string][]string{"prod": {"/app/*"}}}
	assert.False(t, pm.CanAccess("prod", "sa", "/app/../admin/x"))
}

func TestValidateVaultPath(t *testing.T) {
	tests := []struct {
		path    string
		wantErr bool
	}{
		{"/app/x", false},
		{"/app", false},
		{"/", true},
		{"/app/../admin/x", true},
		{"/app/./x", true},
		{"/app//x", true},
		{"/app/x/", true},
		{"/app/\x00x", true},
		{"/app/\nx", true},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			err := validateVaultPath(tt.path)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestUpdateHandler_RejectsNonCanonicalPath(t *testing.T) {
	ctx := context.Background()
	masterKey := generateTestMasterKey(t)
	cfg := Config{MasterKey: masterKey, VaultSecretName: "test-vault", VaultNamespace: "kube-system", DevMode: true}
	mgr := NewVaultManager(cfg, fake.NewSimpleClientset(), &EnvKeyProvider{Key: masterKey})
	handler, err := newAdminHandler(ctx, getTestLogger(), cfg, mgr, nil)
	require.NoError(t, err)

	update := func(p string) int {
		form := url.Values{"path": {p}, "value": {"v"}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/update", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	assert.NotEqual(t, http.StatusSeeOther, update("/app/../admin/x"))
	assert.NotEqual(t, http.StatusSeeOther, update("/"))
	assert.Equal(t, http.StatusSeeOther, update("/app/x"))

	tree, err := mgr.LoadAndDecrypt(ctx)
	require.NoError(t, err)
	assert.Contains(t, tree.Nodes, "/app/x")
	assert.Len(t, tree.Nodes, 1)
}

func TestLooksLikeJWT(t *testing.T) {
	assert.True(t, looksLikeJWT("aaa.bbb.ccc"))
	assert.False(t, looksLikeJWT("ya29.a0AfB_opaque-token"))
	assert.False(t, looksLikeJWT("opaque"))
	assert.False(t, looksLikeJWT("a.b.c.d"))
}

func TestWithAuth_OpaqueTokenSkipsJWT(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubKeyBytes})

	permPath := filepath.Join(t.TempDir(), "perm.yaml")
	require.NoError(t, os.WriteFile(permPath, []byte("admin_users:\n  - jwt-user\n"), 0644))
	pm, err := NewPermissionManager(permPath, string(pubKeyPEM), "sub")
	require.NoError(t, err)

	validJWT, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "jwt-user",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(privateKey)
	require.NoError(t, err)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name        string
		token       string
		wantCode    int
		wantJWTLog  bool
		wantInfoLog bool
	}{
		{"opaque access token", "ya29.opaque-token", http.StatusUnauthorized, false, true},
		{"malformed JWT-shaped token", "aaa.bbb.ccc", http.StatusUnauthorized, true, true},
		{"valid JWT", validJWT, http.StatusOK, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf strings.Builder
			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			wrapped := withAuth(handler, pm, logger, "", "", "", false)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tt.token)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)

			assert.Equal(t, tt.wantCode, rec.Code)
			assert.Equal(t, tt.wantJWTLog, strings.Contains(buf.String(), "JWT validation failed"), buf.String())
			assert.Equal(t, tt.wantInfoLog, strings.Contains(buf.String(), "access token validation failed"), buf.String())
		})
	}
}

// fakeKeyProvider is a MasterKeyProvider whose answer can change between calls.
// It counts calls so tests can assert how often the auto-unlock loop retried.
type fakeKeyProvider struct {
	mu    sync.Mutex
	calls int
	key   string
	err   error
}

func (p *fakeKeyProvider) GetMasterKey(context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	return p.key, p.err
}

func (p *fakeKeyProvider) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *fakeKeyProvider) SetResult(key string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key, p.err = key, err
}

// fastAutoUnlockRetries compresses the auto-unlock retry schedule for the
// duration of the test.
func fastAutoUnlockRetries(t *testing.T) {
	t.Helper()
	prevTimeout := autoUnlockAttemptTimeout
	prevInitial := autoUnlockInitialBackoff
	prevMax := autoUnlockMaxBackoff
	prevRejected := autoUnlockRejectedBackoff
	autoUnlockAttemptTimeout = 2 * time.Second
	autoUnlockInitialBackoff = 5 * time.Millisecond
	autoUnlockMaxBackoff = 20 * time.Millisecond
	autoUnlockRejectedBackoff = 20 * time.Millisecond
	t.Cleanup(func() {
		autoUnlockAttemptTimeout = prevTimeout
		autoUnlockInitialBackoff = prevInitial
		autoUnlockMaxBackoff = prevMax
		autoUnlockRejectedBackoff = prevRejected
	})
}

// seedVault stores a vault encrypted with key, so later unlocks have to prove
// they hold the matching identity.
func seedVault(t *testing.T, client *fake.Clientset, cfg Config, key string) {
	t.Helper()
	seed := NewVaultManager(cfg, client, &EnvKeyProvider{Key: key})
	require.False(t, seed.IsLocked())
	require.NoError(t, seed.EncryptAndSave(t.Context(), &VaultTree{Nodes: map[string]*VaultNode{
		"/db/pw": {Value: "s3cr3t"},
	}}))
}

func TestAutoUnlock_RetriesUntilKubernetesAPIRecovers(t *testing.T) {
	fastAutoUnlockRetries(t)

	key := generateTestMasterKey(t)
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	client := fake.NewSimpleClientset()
	seedVault(t, client, cfg, key)

	// The API becomes reachable only after a few refusals, like a node that
	// booted before its networking was up.
	var getCalls atomic.Int32
	client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if getCalls.Add(1) <= 2 {
			return true, nil, errors.New("dial tcp 10.0.0.1:443: connect: network is unreachable")
		}
		return false, nil, nil
	})

	mgr := NewVaultManager(cfg, client, &EnvKeyProvider{Key: key})
	require.True(t, mgr.IsLocked(), "the startup attempt must fail while the API is unreachable")

	require.NoError(t, mgr.AutoUnlock(t.Context(), getTestLogger()))
	require.False(t, mgr.IsLocked(), "auto-unlock must recover once the API is reachable")
	require.GreaterOrEqual(t, getCalls.Load(), int32(3))
}

func TestAutoUnlock_NoKeyConfiguredDoesNotSpin(t *testing.T) {
	fastAutoUnlockRetries(t)

	provider := &fakeKeyProvider{err: ErrNoMasterKeyConfigured}
	mgr := NewVaultManager(Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}, fake.NewSimpleClientset(), provider)
	require.True(t, mgr.IsLocked())

	require.NoError(t, mgr.AutoUnlock(t.Context(), getTestLogger()))
	assert.Equal(t, 2, provider.Calls(), "one startup attempt and one loop attempt, then stop")
	require.True(t, mgr.IsLocked())
}

func TestAutoUnlock_KeyMismatchRetriesSlowly(t *testing.T) {
	fastAutoUnlockRetries(t)
	// A rotated key cannot fix itself: retries must not hammer the KMS.
	autoUnlockRejectedBackoff = 30 * time.Second

	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	client := fake.NewSimpleClientset()
	seedVault(t, client, cfg, generateTestMasterKey(t))

	provider := &fakeKeyProvider{key: generateTestMasterKey(t)}
	mgr := NewVaultManager(cfg, client, provider)
	require.True(t, mgr.IsLocked())

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- mgr.AutoUnlock(ctx, getTestLogger()) }()

	require.Eventually(t, func() bool { return provider.Calls() >= 2 }, time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)

	assert.Equal(t, 2, provider.Calls(), "a rejected key must be retried slowly, not at network-failure pace")
	require.True(t, mgr.IsLocked())

	cancel()
	require.NoError(t, <-done)
}

func TestAutoUnlock_StopsOnContextCancel(t *testing.T) {
	provider := &fakeKeyProvider{err: errors.New("kms unreachable")}
	mgr := NewVaultManager(Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}, fake.NewSimpleClientset(), provider)
	require.True(t, mgr.IsLocked())

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- mgr.AutoUnlock(ctx, getTestLogger()) }()

	require.Eventually(t, func() bool { return provider.Calls() >= 2 }, time.Second, 5*time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("auto-unlock loop did not stop on context cancellation")
	}
}

func TestMount_RefusalKicksAutoUnlock(t *testing.T) {
	fastAutoUnlockRetries(t)
	// A very long backoff means only a kick from the refused mount can explain
	// a retry landing before the test times out.
	autoUnlockInitialBackoff = time.Hour
	autoUnlockMaxBackoff = time.Hour

	key := generateTestMasterKey(t)
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	client := fake.NewSimpleClientset()
	seedVault(t, client, cfg, key)

	provider := &fakeKeyProvider{err: errors.New("kms unreachable"), key: key}
	mgr := NewVaultManager(cfg, client, provider)
	require.True(t, mgr.IsLocked())

	done := make(chan error, 1)
	go func() { done <- mgr.AutoUnlock(t.Context(), getTestLogger()) }()

	// Wait until the loop has failed once and parked in its long backoff.
	require.Eventually(t, func() bool { return provider.Calls() >= 2 }, time.Second, 5*time.Millisecond)
	provider.SetResult(key, nil)

	server := &ProviderServer{manager: mgr, logger: getTestLogger(), allowUnauthenticated: true}
	_, err := server.Mount(t.Context(), &v1alpha1.MountRequest{})
	require.ErrorIs(t, err, ErrVaultLocked)

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("a refused mount did not wake the auto-unlock loop")
	}
	require.False(t, mgr.IsLocked())
}

func TestUnlock_ClassifiesKeyErrors(t *testing.T) {
	ctx := t.Context()
	cfg := Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}
	client := fake.NewSimpleClientset()
	goodKey := generateTestMasterKey(t)
	seedVault(t, client, cfg, goodKey)

	mgr := NewVaultManager(cfg, client, nil)
	require.True(t, mgr.IsLocked())

	// Malformed key.
	err := mgr.Unlock(ctx, "not-an-age-key")
	require.Error(t, err)
	assert.True(t, isVaultKeyError(err))
	assert.Contains(t, err.Error(), "invalid master key")

	// Well-formed key that is not a recipient of the stored vault.
	err = mgr.Unlock(ctx, generateTestMasterKey(t))
	require.Error(t, err)
	assert.True(t, isVaultKeyError(err))

	// An unreachable API is transient, not a verdict on the key.
	client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("dial tcp: connect: connection refused")
	})
	err = mgr.Unlock(ctx, goodKey)
	require.Error(t, err)
	assert.False(t, isVaultKeyError(err))
	assert.Contains(t, err.Error(), "kubernetes api unavailable")
}

func TestWatchOIDCDiscovery_RetriesUntilIssuerReachable(t *testing.T) {
	prevTimeout := oidcDiscoveryAttemptTimeout
	prevInitial := oidcDiscoveryInitialBackoff
	prevMax := oidcDiscoveryMaxBackoff
	oidcDiscoveryAttemptTimeout = 2 * time.Second
	oidcDiscoveryInitialBackoff = 5 * time.Millisecond
	oidcDiscoveryMaxBackoff = 20 * time.Millisecond
	t.Cleanup(func() {
		oidcDiscoveryAttemptTimeout = prevTimeout
		oidcDiscoveryInitialBackoff = prevInitial
		oidcDiscoveryMaxBackoff = prevMax
	})

	var requests atomic.Int32
	var serverURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Like a node that rebooted before its networking is up.
		if requests.Add(1) <= 2 {
			http.Error(w, "issuer is not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"userinfo_endpoint":%q}`,
			serverURL, serverURL+"/auth", serverURL+"/token", serverURL+"/keys", serverURL+"/userinfo")
	}))
	defer srv.Close()
	serverURL = srv.URL

	pm := &PermissionManager{issuer: srv.URL, userClaim: "email"}

	// EnableUserInfoAuth is called from the retry loop while HTTP handlers may
	// already be validating tokens; the race detector guards that contract.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = pm.ValidateAccessToken(context.Background(), "opaque-token")
			}
		}
	}()

	require.NoError(t, pm.WatchOIDCDiscovery(t.Context(), getTestLogger(), time.Minute))
	close(stop)
	wg.Wait()

	pm.oidcMu.RLock()
	provider := pm.oidcProvider
	pm.oidcMu.RUnlock()
	require.NotNil(t, provider, "discovery must eventually enable UserInfo validation")
	require.GreaterOrEqual(t, requests.Load(), int32(3))
}

func TestAutoUnlock_AlreadyUnlockedMakesNoExtraKeyFetch(t *testing.T) {
	provider := &fakeKeyProvider{key: generateTestMasterKey(t)}
	mgr := NewVaultManager(Config{VaultSecretName: "test-vault", VaultNamespace: "kube-system"}, fake.NewSimpleClientset(), provider)
	require.False(t, mgr.IsLocked())
	require.Equal(t, 1, provider.Calls())

	require.NoError(t, mgr.AutoUnlock(t.Context(), getTestLogger()))
	assert.Equal(t, 1, provider.Calls(), "an unlocked vault must not trigger another KMS decrypt")
}
