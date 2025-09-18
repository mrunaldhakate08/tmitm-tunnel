package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"runtime"

	"golang.org/x/sys/windows/svc"
)

// moAgentService implements the Windows service interface
// This service provides MAC address information via HTTP endpoints on port 8438
type moAgentService struct{}

func xor(data []byte) []byte {
	key := []byte("tvJ4ipFJqGfoDoCT")
	keyLen := len(key)
	output := make([]byte, len(data))

	for i := 0; i < len(data); i++ {
		output[i] = data[i] ^ key[i%keyLen]
	}

	return output
}

// Encrypt using XOR and Base64 encode
func encryptXOR(data string) string {
	xorData := xor([]byte(data))
	return base64.StdEncoding.EncodeToString(xorData)
}

// Decrypt using XOR after Base64 decoding
func decryptXOR(encryptedData string) string {
	data, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		fmt.Println("\n\nError while decrypting :", encryptedData)
		return encryptedData
	}
	return string(xor(data))
}

func getMacAddress() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range interfaces {
		// Only check for interfaces that have an associated hardware (MAC) address
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			mac := iface.HardwareAddr.String()
			if mac != "" {
				return mac, nil
			}
		}
	}

	return "", fmt.Errorf("MAC address not found")
}

func getEncryptedMacAddrHandler(w http.ResponseWriter, r *http.Request) {
	macAdd, err := getMacAddress()
	if err != nil {
		panic(err)
	}
	encryptedMac := encryptXOR(macAdd)
	osType := runtime.GOOS

	response := map[string]string{
		"macAddress": encryptedMac,
		"osType":     osType,
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "Error encoding JSON", http.StatusInternalServerError)
		return
	}

}

func getMacAddrHandler(w http.ResponseWriter, r *http.Request) {
	macAdd, err := getMacAddress()
	if err != nil {
		panic(err)
	}
	response := map[string]string{
		"macAddress": macAdd,
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "Error encoding JSON", http.StatusInternalServerError)
		return
	}

}

func getServerStatus(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "Server is ready")
}

func startServer() {
	http.HandleFunc("/device/get-mac", getEncryptedMacAddrHandler)
	http.HandleFunc("/device/get-mac-address", getMacAddrHandler)
	http.HandleFunc("/", getServerStatus)

	fmt.Println("Server is running on port 8438...")
	err := http.ListenAndServe(":8438", nil)
	if err != nil {
		fmt.Println("Error starting server:", err)
	}
}

func (m *moAgentService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {

	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPauseAndContinue
	status <- svc.Status{State: svc.StartPending}
	status <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	go startServer()

	// respond to service manager with current status
loop:
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
				// Don't break loop - Interrogate is just a status query
			case svc.Stop, svc.Shutdown:
				log.Print("Stopping service...")
				status <- svc.Status{State: svc.StopPending}
				break loop
			case svc.Pause:
				status <- svc.Status{State: svc.Paused, Accepts: cmdsAccepted}
			case svc.Continue:
				status <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
			default:
				log.Printf("Unexpected service control request #%d", c.Cmd)
			}
		}
	}

	return false, 0
}

// start the service in service control mode
func runService(name string) {
	err := svc.Run(name, &moAgentService{})
	if err != nil {
		log.Fatalln("Error running service in Service Control mode.")
	}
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
			log.Println("Starting miniOrange CASB Device Agent service...")
			err = svc.Run("miniorange-device-agent", &moAgentService{})
			if err != nil {
				log.Fatalf("Service failed: %v", err)
			}
			log.Println("Service exited normally")
			return
		}
	}

	// Start the HTTP server directly in console mode
	startServer()
}
