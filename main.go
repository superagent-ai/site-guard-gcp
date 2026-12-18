package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func newHealthMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
		}
	})
	return mux
}

func main() {
	level := slog.LevelInfo
	if strings.EqualFold(os.Getenv("LOG_LEVEL"), "debug") {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	port := envOrDefault("PORT", "8080")
	healthPort := envOrDefault("HEALTH_PORT", "8081")
	baseURL := envOrDefault("SUPERAGENT_URL", "https://www.superagent.sh")
	siteKey := strings.TrimSpace(os.Getenv("SUPERAGENT_SITE_KEY"))
	ttl := time.Duration(envIntOrDefault("CONFIG_TTL_SECONDS", 60)) * time.Second
	decoyTimeout := time.Duration(envIntOrDefault("DECOY_TIMEOUT_MS", 2500)) * time.Millisecond
	instanceID := uuid.NewString()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	store := NewConfigStore(baseURL, siteKey, instanceID, ttl, decoyTimeout, logger)
	store.Start(ctx)

	lis, err := net.Listen("tcp", ":"+port)
	if err != nil {
		logger.Error("failed to listen", "port", port, "error", err)
		os.Exit(1)
	}

	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, NewProcessor(store, logger))

	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthSrv.SetServingStatus(extprocv3.ExternalProcessor_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, healthSrv)

	var httpHealth *http.Server
	if healthPort != "0" && !strings.EqualFold(healthPort, "false") && healthPort != port {
		if hLis, hErr := net.Listen("tcp", ":"+healthPort); hErr != nil {
			logger.Warn("failed to bind HTTP health port; continuing with gRPC only", "health_port", healthPort, "error", hErr)
		} else {
			httpHealth = &http.Server{
				Handler:           newHealthMux(),
				ReadHeaderTimeout: 5 * time.Second,
			}
			go func() {
				if err := httpHealth.Serve(hLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Warn("HTTP health server stopped", "error", err)
				}
			}()
		}
	}

	go func() {
		<-ctx.Done()
		logger.Info("shutting down Site Guard GCP callout server")
		healthSrv.Shutdown()
		if httpHealth != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpHealth.Shutdown(shutCtx)
			cancel()
		}
		done := make(chan struct{})
		go func() {
			grpcServer.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			grpcServer.Stop()
		}
	}()

	logger.Info("starting Site Guard GCP callout server",
		"port", port,
		"health_port", healthPort,
		"superagent_url", baseURL,
		"instance_id", instanceID,
		"config_ttl_s", int(ttl.Seconds()),
	)
	if err := grpcServer.Serve(lis); err != nil {
		logger.Error("gRPC server stopped with error", "error", err)
		os.Exit(1)
	}
}
