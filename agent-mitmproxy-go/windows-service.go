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
    "log"
    "os"
    "os/exec"
    "runtime"
    "strconv"
    "sync"
    "time"

    "golang.org/x/sys/windows/svc"
)

type casbService struct{}

func (m *casbService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
    const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown

    
    changes <- svc.Status{State: svc.StartPending}
    log.Println("Service starting...")

    
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()


    changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
    log.Println("Service reported as running")

    
    var wg sync.WaitGroup
    initComplete := make(chan bool, 1)

    wg.Add(1)
    go func() {
        defer wg.Done()
        defer func() {
            if r := recover(); r != nil {
                log.Printf("Service initialization panic: %v", r)
                initComplete <- false
                return
            }
        }()

        log.Println("Starting service initialization...")
        success := runService(ctx)
        initComplete <- success
        log.Println("Service initialization completed")
    }()

    
loop:
    for {
        select {
        case c := <-r:
            switch c.Cmd {
            case svc.Interrogate:
                changes <- c.CurrentStatus
                log.Println("Service interrogated")
            case svc.Stop, svc.Shutdown:
                log.Println("Service stop requested - initiating shutdown")
                break loop
            default:
                log.Printf("Unexpected control request #%d", c)
            }
        case success := <-initComplete:
            if !success {
                log.Println("Service initialization failed")
                return false, 1 
            }
            log.Println("Service initialization successful")
        }
    }

    changes <- svc.Status{State: svc.StopPending}
    log.Println("Service stopping...")
    cancel()

    
    done := make(chan struct{})
    go func() {
        wg.Wait()
        close(done)
    }()

    select {
    case <-done:
        log.Println("Service stopped gracefully")
    case <-time.After(3 * time.Second):
        log.Println("Service stop timeout - killing process forcefully")
        forceKillProcess()
    }

    return false, 0
}

func forceKillProcess() {
    log.Println("Force killing process and children...")

    
    pid := os.Getpid()
    log.Printf("Killing PID: %d", pid)

    
    cmd := exec.Command("taskkill", "/f", "/pid", strconv.Itoa(pid), "/t")
    cmd.Run()

    
    exec.Command("taskkill", "/f", "/im", "miniorange-casb-agent.exe").Run()

    
    os.Exit(0)
}

func runService(ctx context.Context) bool {
    defer func() {
        if r := recover(); r != nil {
            log.Printf("Service panic: %v", r)
        }
    }()

    log.Println("Initializing server log streams...")
    
    server_log_recorder.InitializeServerLogStream()

    log.Println("Loading server configuration...")
    
    config := serverConfig.LoadServerConfig()
    if config == nil {
        log.Println("Failed to load server configuration")
        return false
    }

    log.Println("Loading certificate authority...")
    
    certificateAuthority := serverConfig.LoadCertificateConfig(config)
    if certificateAuthority == nil {
        log.Println("Failed to load certificate authority")
        return false
    }

    log.Println("Initializing session manager...")
    
    services.InitSessionManager()

    log.Println("Starting health check service...")
    
	
    go func() {
        defer func() {
            if r := recover(); r != nil {
                log.Printf("Health check service panic: %v", r)
            }
        }()
        serverHealthCheckHandlers.StartHealthCheckService()
    }()

    log.Println("Starting MITM server...")
    
    serverDone := make(chan struct{})
    go func() {
        defer close(serverDone)
        defer func() {
            if r := recover(); r != nil {
                log.Printf("MITM server panic: %v", r)
            }
        }()
        serverConfig.LaunchMitmServer(config, certificateAuthority)
    }()

    
    go func() {
        <-ctx.Done()
        log.Println("Context cancelled - forcing process termination")
        time.Sleep(1 * time.Second) 
        forceKillProcess()
    }()

    log.Println("Service initialization complete - entering main loop")

    
    select {
    case <-ctx.Done():
        log.Println("Context cancelled - shutting down service")
        forceKillProcess()
        return true
    case <-serverDone:
        log.Println("MITM server exited")
        return true
    }
}

func main() {
    
    if runtime.GOOS == "windows" {
        isIntSess, err := svc.IsAnInteractiveSession()
        if err != nil {
            log.Fatalf("Failed to determine if running interactively: %v", err)
        }

        if !isIntSess {
            
            log.Println("Starting CASB service...")
            err = svc.Run("miniorange-casb-agent", &casbService{})
            if err != nil {
                log.Fatalf("Service failed: %v", err)
            }
            log.Println("Service exited normally")
            return
        }
    }

    log.Println("Running in console mode...")
    runService(context.Background())
}