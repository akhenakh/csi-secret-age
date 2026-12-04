package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/secret"
	"strings"

	"filippo.io/age"
	"github.com/caarlos0/env/v11"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// runMigrationCommand is the `csi-secret-age migrate-pq` entry point. It uses
// the same configuration and key provider as the server: the configured key
// must still be the legacy X25519 identity that encrypts the stored vault.
func runMigrationCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("migrate-pq", flag.ContinueOnError)
	out := fs.String("out", "", "path to write the new post-quantum identity (required, must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}
	if err := cfg.ResolveSecrets(); err != nil {
		return err
	}
	client, err := newKubernetesClient(cfg)
	if err != nil {
		return err
	}
	return runPQMigration(ctx, cfg, client, resolveKeyProvider(&cfg), *out)
}

// runPQMigration rotates the vault from a legacy X25519 master key to a fresh
// post-quantum hybrid identity. The new identity is written to outPath before
// the Kubernetes Secret is replaced, so a failed update never loses the key.
// Any writer still unlocked with the old key must be stopped: it would
// otherwise overwrite the migrated vault with legacy encryption.
func runPQMigration(ctx context.Context, cfg Config, client kubernetes.Interface, provider MasterKeyProvider, outPath string) error {
	if provider == nil {
		return ErrNoMasterKeyConfigured
	}
	if outPath == "" {
		return errors.New("output path is required")
	}
	if _, err := os.Stat(outPath); err == nil {
		return fmt.Errorf("output file %q already exists; refusing to overwrite", outPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to check output file %q: %w", outPath, err)
	}

	var oldIdentity *age.X25519Identity
	var parseErr error
	secret.Do(func() {
		key, err := provider.GetMasterKey(ctx)
		if err != nil {
			parseErr = err
			return
		}
		if key == "" {
			parseErr = ErrNoMasterKeyConfigured
			return
		}
		ids, err := age.ParseIdentities(strings.NewReader(key))
		if err != nil {
			parseErr = fmt.Errorf("invalid master key: %w", err)
			return
		}
		for _, id := range ids {
			switch id := id.(type) {
			case *age.HybridIdentity:
				parseErr = errors.New("vault already uses a post-quantum key; migration is not needed")
				return
			case *age.X25519Identity:
				oldIdentity = id
				return
			}
		}
		parseErr = errors.New("no age identity found in master key")
	})
	if parseErr != nil {
		return parseErr
	}

	secrets := client.CoreV1().Secrets(cfg.VaultNamespace)
	sec, err := secrets.Get(ctx, cfg.VaultSecretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to read vault secret: %w", err)
	}
	oldCiphertext, ok := sec.Data["vault.enc"]
	if !ok || len(oldCiphertext) == 0 {
		return errors.New("vault secret has no encrypted data; nothing to migrate")
	}

	var tree VaultTree
	var decryptErr error
	secret.Do(func() {
		reader, err := age.Decrypt(bytes.NewReader(oldCiphertext), oldIdentity)
		if err != nil {
			decryptErr = fmt.Errorf("failed to decrypt vault with the legacy key: %w", err)
			return
		}
		plaintext, err := io.ReadAll(reader)
		if err != nil {
			decryptErr = err
			return
		}
		if err := json.Unmarshal(plaintext, &tree); err != nil {
			decryptErr = err
			return
		}
		tree.normalizeKeys()
	})
	if decryptErr != nil {
		return decryptErr
	}

	var newIdentity *age.HybridIdentity
	var genErr error
	secret.Do(func() {
		newIdentity, genErr = age.GenerateHybridIdentity()
	})
	if genErr != nil {
		return fmt.Errorf("failed to generate post-quantum key: %w", genErr)
	}

	newCiphertext, err := encryptTree(&tree, newIdentity)
	if err != nil {
		return err
	}

	var verifyErr error
	secret.Do(func() {
		expected, err := json.Marshal(&tree)
		if err != nil {
			verifyErr = err
			return
		}
		reader, err := age.Decrypt(bytes.NewReader(newCiphertext), newIdentity)
		if err != nil {
			verifyErr = err
			return
		}
		got, err := io.ReadAll(reader)
		if err != nil {
			verifyErr = err
			return
		}
		if !bytes.Equal(expected, got) {
			verifyErr = errors.New("post-quantum round-trip did not preserve the vault")
		}
	})
	if verifyErr != nil {
		return fmt.Errorf("migration aborted: %w", verifyErr)
	}

	var writeErr error
	secret.Do(func() {
		content := fmt.Sprintf("%s\n# public key: %s\n", newIdentity.String(), newIdentity.Recipient().String())
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			writeErr = err
			return
		}
		if _, err := io.WriteString(f, content); err != nil {
			f.Close()
			writeErr = err
			return
		}
		writeErr = f.Close()
	})
	if writeErr != nil {
		return fmt.Errorf("failed to write new identity to %q: %w", outPath, writeErr)
	}

	// Re-read to detect a concurrent write by a pod that is still unlocked
	// with the legacy key. Its version of the vault would be lost otherwise.
	sec, err = secrets.Get(ctx, cfg.VaultSecretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to re-read vault before update: %w", err)
	}
	if !bytes.Equal(sec.Data["vault.enc"], oldCiphertext) {
		return errors.New("vault changed during migration; stop all writers and retry with a fresh output path")
	}
	sec.Data["vault.enc"] = newCiphertext
	if _, err := secrets.Update(ctx, sec, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("failed to write post-quantum vault: %w", err)
	}

	fmt.Printf("Vault migrated to post-quantum encryption.\n")
	fmt.Printf("New public key: %s\n", newIdentity.Recipient().String())
	fmt.Printf("New identity written to %s (mode 0600). Re-wrap it in your KMS and restart the provider pods.\n", outPath)
	return nil
}
