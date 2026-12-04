# Post-quantum key migration

age v1.4.0 makes post-quantum keys the default and warns about legacy X25519
keys. X25519 is not resistant to a future cryptographically relevant quantum
computer, and an attacker who recorded `vault.enc` can decrypt that old copy
later. This provider therefore now accepts **only** post-quantum identities
(`AGE-SECRET-KEY-PQ-1...` / `age1pq1...`); this document describes how to rotate
an existing installation.

New installations need no migration: `age-keygen` v1.4.0 already emits PQ keys,
and dev mode generates a hybrid identity. Existing vaults must be rotated once
with `csi-secret-age migrate-pq`.

## What changes

| | Before | After |
|---|---|---|
| age module | v1.3.2 | v1.4.0 |
| Identity type | `*age.X25519Identity` | `*age.HybridIdentity` |
| Recipient / stanza | `X25519` | `mlkem768x25519` |
| Identity prefix | `AGE-SECRET-KEY-1...` / `age1...` | `AGE-SECRET-KEY-PQ-1...` / `age1pq1...` |
| Stored vault | encrypted to the X25519 recipient | encrypted to the hybrid recipient |
| Master key source | `MASTER_KEY[_FILE]`, AWS/GCP KMS blob | same mechanism, new wrapping key |

The new recipient carries age's `postquantum` label, so `age.Encrypt` refuses to
mix legacy and PQ recipients in one file. There is no additive rollout: the old
key cannot decrypt the new vault and the new key cannot decrypt the old vault.
Migration is a key rotation plus a re-encryption of the whole vault, so plan a
brief maintenance window.

## Preflight

1. **Confirm the current key type.** The configured identity starts with
   `AGE-SECRET-KEY-1` (or the KMS blob decrypts to one). Export and inspect the
   stored vault:

   ```bash
   kubectl get secret csi-secret-age-backend -n kube-system \
     -o jsonpath='{.data.vault\.enc}' | base64 -d > vault.age
   age-inspect vault.age        # expect stanza "X25519"
   ```

2. **Back up everything.** Keep the vault, the old identity, and the old KMS
   ciphertext until the new key has unlocked a running provider:

   ```bash
   kubectl get secret csi-secret-age-backend -n kube-system -o json > vault-backup.json
   kubectl get secret age-kms-ciphertext -n kube-system -o json > kms-backup.json  # AWS
   kubectl get secret age-gcpkms-ciphertext -n kube-system -o json > gcp-kms-backup.json  # GCP
   ```

3. **Stop all writers.** Every running provider pod holds its identity in
   memory. A pod still unlocked with the old key can overwrite `vault.enc`
   with legacy encryption after the migration. The command detects a changed
   Secret and aborts rather than clobbering it, but the safe procedure is a
   maintenance window with no provider pods writing: patch the DaemonSet with
   a `nodeSelector` no node matches, wait for pods to terminate, and restore it
   after the key has been updated. Mounted files in already-running workloads
   remain readable; new mounts fail during the window.

4. **Build the migration binary with the right provider tags.** The binary must
   include the experiment that wipes plaintext memory, and the KMS tag matching
   your deployment (see `README_AWS.md` / `README_GCP.md` for `go.work` setup):

   ```bash
   GOEXPERIMENT=runtimesecret go build -tags kms -o csi-secret-age .        # AWS KMS
   GOEXPERIMENT=runtimesecret go build -tags gcpkms -o csi-secret-age .     # GCP KMS
   GOEXPERIMENT=runtimesecret go build -tags "kms,gcpkms" -o csi-secret-age .
   ```

## Run the migration

The command uses the same configuration as the server: `VAULT_SECRET_NAME`,
`VAULT_NAMESPACE`, and whichever key source is configured (`MASTER_KEY_FILE`,
`KMS_CIPHERTEXT_FILE`, `GCP_KMS_CIPHERTEXT_FILE` + `GCP_KMS_KEY_NAME_FILE`). It
fetches the **current** (legacy) key through that provider — for KMS this means
the pod/workstation needs `kms:Decrypt` / `roles/cloudkms.cryptoKeyDecrypter`.

Run it from a trusted workstation with cluster and cloud credentials, or as a
one-off pod using the provider's ServiceAccount:

```bash
KMS_CIPHERTEXT_FILE=/etc/csi-secret-age/kms/ciphertext \
VAULT_SECRET_NAME=csi-secret-age-backend \
VAULT_NAMESPACE=kube-system \
./csi-secret-age migrate-pq -out /secure/pq-key.txt
```

`-out` is required and must not already exist. The command:

1. decrypts the current vault with the legacy key inside `runtime/secret.Do`;
2. generates a fresh `HybridIdentity`;
3. re-encrypts the tree to its `HybridRecipient` and verifies a round-trip;
4. writes the new identity to `-out` with mode `0600` (age-keygen format, with
   the public key as a comment);
5. re-reads the Kubernetes Secret to detect a concurrent write, then replaces
   `vault.enc` with optimistic locking.

The file is written before the Secret is updated, so a failed Kubernetes update
never loses the new key. If the update fails, retry with a **new** `-out` path
(the old one is intentionally never overwritten).

## Re-wrap the new key in KMS

The KMS ciphertext blobs wrap the old identity. Encrypt the file produced by
the migration and replace the configured blob.

**AWS KMS**

```bash
aws kms encrypt \
  --key-id arn:aws:kms:<region>:<account>:key/<key-id> \
  --plaintext fileb:///secure/pq-key.txt \
  --output text --query CiphertextBlob > pq-ciphertext.b64

kubectl create secret generic age-kms-ciphertext-pq -n kube-system \
  --from-file=ciphertext=pq-ciphertext.b64 --dry-run=client -o yaml | kubectl apply -f -
```

Point the DaemonSet's `KMS_CIPHERTEXT_FILE` mount at `age-kms-ciphertext-pq`,
or replace the data in the existing Secret:

```bash
BLOB=$(cat pq-ciphertext.b64)
kubectl patch secret age-kms-ciphertext -n kube-system --type merge \
  -p "{\"stringData\":{\"ciphertext\":\"$BLOB\"}}"
```

**GCP Cloud KMS**

```bash
gcloud kms encrypt \
  --location global --keyring my-keyring --key my-key \
  --plaintext-file /secure/pq-key.txt --ciphertext-file - | base64 -w0 > pq-ciphertext.b64

BLOB=$(cat pq-ciphertext.b64)
kubectl patch secret age-gcpkms-ciphertext -n kube-system --type merge \
  -p "{\"stringData\":{\"ciphertext\":\"$BLOB\"}}"
```

Keep `GCP_KMS_KEY_NAME` unchanged. For `MASTER_KEY_FILE` deployments, put the
migration output into the existing mounted key Secret instead of re-wrapping.

The identity file may contain the `# public key:` comment line; both
`ParseIdentities` and the file-backed provider ignore comment lines and trim
whitespace.

## Rollout and verification

1. Deploy the new provider image (it rejects legacy keys, so pods using the
   old blob stay locked — this is expected).
2. Apply the new KMS ciphertext / master key Secret.
3. Restore the DaemonSet's `nodeSelector` (or re-create pods) so providers
   start with the new key. The KMS provider resolves its key at startup;
   changing the Secret alone does not update a running pod.
4. Confirm auto-unlock and that mounts work:

   ```bash
   kubectl logs -l app=csi-secret-age -n kube-system | grep -i unlocked
   kubectl get secret csi-secret-age-backend -n kube-system \
     -o jsonpath='{.data.vault\.enc}' | base64 -d > vault-pq.age
   age-inspect vault-pq.age          # expect "mlkem768x25519" and "uses post-quantum encryption"
   AGE_PQC_REQUIRED=YES age-inspect vault-pq.age
   ```

   Then create a test pod with a `SecretProviderClass` and verify the file is
   mounted. Optionally add/update an entry in the Web UI to prove writes work:
   every write re-encrypts the vault to the new recipient.

5. Retire the old material: delete the old ciphertext Secret, revoke the old
   KMS grant if applicable, and remove local legacy key files.

## Risks and limitations

- **Retroactive exposure cannot be undone.** If the old `vault.enc` was
  recorded by an attacker, assume its contents are compromised. Rotate the
  actual secret values for high-value entries, not just the wrapping key.
- **No zero-downtime path.** A dual-recipient file would remain only as secure
  as the legacy stanza, so the migration intentionally uses a single PQ
  recipient and requires a maintenance window.
- **Rolling updates need care.** Old and new pods cannot decrypt each other's
  vault versions. Complete the migration before starting new pods with the new
  key, and stop old writers before running the command.
- **Rollback** requires restoring both `vault-backup.json` and the old KMS
  ciphertext Secret, plus the previous image. It does not undo any past
  exposure of the legacy ciphertext.
- **Size:** the PQ stanza adds roughly 1.6 KB to the vault header — negligible
  against the Kubernetes 1 MB Secret limit, but worth noting for very large
  trees.
- `AGE_PQC_REQUIRED` affects the `age` CLI, not this Go library. The provider
  enforces PQ-only keys in `VaultManager.Unlock` itself.
