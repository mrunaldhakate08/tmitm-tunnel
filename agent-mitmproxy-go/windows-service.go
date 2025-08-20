//go:build windows
// +build windows

package main

import (
	_ "agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/serverComponents/serverHealthCheckHandlers"
	"agent-mitmproxy-go/serverConfig"
	"agent-mitmproxy-go/services"
	_ "agent-mitmproxy-go/storage/localStorage"
	"context"
	"fmt"
	"log"
	"runtime"
	"sync"

	"golang.org/x/sys/windows/svc"
)

type casbService struct{}

func (m *casbService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	// Create a context that can be cancelled
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	// Start the actual service logic
	wg.Add(1)
	go func() {
		defer wg.Done()
		runService(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

loop:
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				break loop
			default:
				log.Printf("Unexpected control request #%d", c)
			}
		}
	}
	changes <- svc.Status{State: svc.StopPending}
	cancel()  // Signal the service to stop
	wg.Wait() // Wait for service to finish
	return
}

func runService(ctx context.Context) {
	// Initializing the Server Debug and Error Logs Streams
	server_log_recorder.InitializeServerLogStream()

	// Initializing server configurations onto the system
	config := serverConfig.LoadServerConfig()

	// Initializing Local Storage
	services.InitSessionManager()

	// Loading the Certificate Authority in MITM server engine
	certificateAuthority := serverConfig.LoadCertificateConfig(config)

	// Launch Healthcheck for the CASB Server
	go serverHealthCheckHandlers.StartHealthCheckService()

	// Launching the MITM service
	serverConfig.LaunchMitmServer(config, certificateAuthority)
}

func main() {
	// On Windows, check if we should run as service or console
	if runtime.GOOS == "windows" {
		isIntSess, err := svc.IsAnInteractiveSession()
		if err != nil {
			log.Fatalf("Failed to determine if running interactively: %v", err)
		}

		if !isIntSess {
			// Running as Windows service
			log.Println("Starting CASB service...")
			err = svc.Run("CASB Service", &casbService{})
			if err != nil {
				log.Fatalf("Service failed: %v", err)
			}
			return
		}
	}

	// Running in console mode (debug/development) or non-Windows platform
	fmt.Println("Running in console mode...")
	runService(context.Background())
}
