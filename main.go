package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"filippo.io/age"
	"github.com/caarlos0/env/v11"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"runtime/secret"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

// slogLevel parses a log-level string into a slog.Level.
func slogLevel(level string) (slog.Level, error) {
	switch strings.ToUpper(level) {
	case "DEBUG":
		return slog.LevelDebug, nil
	case "INFO":
		return slog.LevelInfo, nil
	case "WARN", "WARNING":
		return slog.LevelWarn, nil
	case "ERROR":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("unknown log level %q", level)
	}
}

func newKubernetesClient(cfg Config) (kubernetes.Interface, error) {
	if cfg.DevMode {
		return fake.NewSimpleClientset(), nil
	}
	k8sConfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(k8sConfig)
}

func main() {
	// One-shot key rotation. It parses its own config and exits when done so
	// the gRPC and HTTP servers are never started.
	if len(os.Args) > 1 && os.Args[1] == "migrate-pq" {
		if err := runMigrationCommand(context.Background(), os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "migrate-pq:", err)
			os.Exit(1)
		}
		return
	}

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		fmt.Printf("failed to parse config: %+v\n", err)
		os.Exit(1)
	}
	if err := cfg.ResolveSecrets(); err != nil {
		fmt.Printf("failed to resolve secrets: %+v\n", err)
		os.Exit(1)
	}

	level, err := slogLevel(cfg.LogLevel)
	if err != nil {
		fmt.Printf("invalid LOG_LEVEL: %v\n", err)
		os.Exit(1)
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	// secret.Enabled() only reports true while Do is on the call stack, so it
	// must be probed from inside Do. A direct call from main always returns
	// false even when the experiment is compiled in and active.
	var memoryWipingActive bool
	secret.Do(func() {
		memoryWipingActive = secret.Enabled()
	})
	if memoryWipingActive {
		logger.Info("runtime/secret active: temporary secret memory will be wiped.")
	} else {
		logger.Warn("runtime/secret NOT active (experiment disabled or unsupported platform). Plaintext secrets may linger in heap memory.")
	}

	if cfg.DevMode {
		logger.Warn("DEV MODE enabled: using fake Kubernetes client and auto-generated master key")
	}
	k8sClient, err := newKubernetesClient(cfg)
	if err != nil {
		logger.Error("Failed to create Kubernetes client", "error", err)
		os.Exit(1)
	}

	// Auto-generate a throwaway key in dev mode so the vault is immediately usable
	if cfg.DevMode && cfg.MasterKey == "" && cfg.KMSCiphertext == "" && cfg.GCPKMSCiphertext == "" {
		var identity *age.HybridIdentity
		var genErr error
		secret.Do(func() {
			identity, genErr = age.GenerateHybridIdentity()
			if genErr == nil {
				cfg.MasterKey = identity.String()
			}
		})
		if genErr != nil {
			logger.Error("Failed to generate dev mode master key", "error", genErr)
			os.Exit(1)
		}
		logger.Info("Dev mode auto-generated master key", "key", cfg.MasterKey)
	}

	keyProvider := resolveKeyProvider(&cfg)
	manager := NewVaultManager(cfg, k8sClient, keyProvider)

	// Without a permissions file there is no authentication on the Web UI and
	// no namespace ACL on mounts, so refuse to start outside of dev mode.
	if cfg.PermConfigPath == "" {
		if !cfg.DevMode {
			logger.Error("PERM_CONFIG_PATH is required; refusing to start with an unauthenticated Web UI and unrestricted mounts (set DEV_MODE=true for local development)")
			os.Exit(1)
		}
		logger.Warn("DEV MODE without PERM_CONFIG_PATH: Web UI is unauthenticated and every pod can mount every secret")
	}

	// An empty JWT_ADMIN_VALUE would match requests that omit the admin header
	// entirely, granting admin to every header-authenticated user.
	if cfg.JWTAdminHeader != "" && cfg.JWTAdminValue == "" {
		logger.Error("JWT_ADMIN_HEADER is set but JWT_ADMIN_VALUE is empty; refusing to start")
		os.Exit(1)
	}

	var permMgr *PermissionManager
	if cfg.PermConfigPath != "" {
		var errPerm error
		permMgr, errPerm = NewPermissionManagerWithJWTConfig(cfg.PermConfigPath, JWTKeyConfig{
			PublicKeyPEM:    cfg.JWTPublicKey,
			JWKSURL:         cfg.JWTJWKSURL,
			JWKSJSON:        cfg.JWTJWKS,
			RefreshInterval: cfg.JWTJWKSRefreshInterval,
			Audience:        cfg.JWTAudience,
			Issuer:          cfg.JWTIssuer,
		}, cfg.JWTUserClaim)
		if errPerm != nil {
			logger.Error("Failed to load permissions", "error", errPerm)
			os.Exit(1)
		}
		logger.Info("Permissions loaded", "path", cfg.PermConfigPath, "user_claim", cfg.JWTUserClaim)

		if cfg.JWTUserHeader != "" {
			logger.Warn("Header-based authentication enabled: trusting upstream proxy to set header",
				"user_header", cfg.JWTUserHeader,
				"admin_header", cfg.JWTAdminHeader,
				"admin_value", cfg.JWTAdminValue,
			)
		}
	}

	if manager.IsLocked() {
		logger.Warn("Starting in LOCKED mode: secret mounts are refused until the vault is unlocked (retrying via the key provider, or through the Web UI)")
	} else {
		logger.Info("Started successfully in UNLOCKED mode via the configured master key provider.")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	g, ctx := errgroup.WithContext(ctx)

	// 0. Vault auto-unlock retries. Right after a node reboots the Kubernetes
	// API and the cloud KMS can be unreachable for tens of seconds; a single
	// startup attempt would leave the node locked and refusing every mount
	// until an operator intervenes.
	g.Go(func() error {
		return manager.AutoUnlock(ctx, logger)
	})

	// 0b. OIDC discovery for opaque access-token validation. Same boot race:
	// retry until the issuer is reachable instead of silently disabling the
	// UserInfo path until the pod is restarted. Failure is non-fatal: the JWT
	// and header auth paths still work without it.
	if permMgr != nil && cfg.JWTIssuer != "" {
		g.Go(func() error {
			return permMgr.WatchOIDCDiscovery(ctx, logger, cfg.OAuthUserInfoCacheTTL)
		})
	}

	// 1. Permissions file watcher
	if permMgr != nil {
		g.Go(func() error {
			return permMgr.Watch(ctx, logger)
		})
	}

	// 2. gRPC CSI Server
	g.Go(func() error {
		if err := os.Remove(cfg.SocketPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0755); err != nil {
			return err
		}
		lis, err := net.Listen("unix", cfg.SocketPath)
		if err != nil {
			return err
		}
		os.Chmod(cfg.SocketPath, 0700)

		grpcServer := grpc.NewServer()
		v1alpha1.RegisterCSIDriverProviderServer(grpcServer, &ProviderServer{manager: manager, permMgr: permMgr, logger: logger, allowUnauthenticated: cfg.DevMode})

		logger.Info("gRPC Provider listening", "socket", cfg.SocketPath)
		go func() { <-ctx.Done(); grpcServer.GracefulStop() }()
		return grpcServer.Serve(lis)
	})

	// 3. HTTP Admin Server
	g.Go(func() error {
		return startHTTPServer(ctx, logger, cfg, manager, permMgr)
	})

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-interrupt:
		logger.Info("Shutting down")
		cancel()
	case <-ctx.Done():
	}

	if err := g.Wait(); err != nil && err != context.Canceled && err != http.ErrServerClosed {
		logger.Error("Server error", "error", err)
		os.Exit(1)
	}
}
