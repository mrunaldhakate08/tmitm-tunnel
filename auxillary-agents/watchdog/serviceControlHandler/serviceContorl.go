package serviceControlHandler

import (
	"fmt"
	"log"
	"os/exec"
	"time"
	
	"watchdog-service/notifications"
)


func StartService(serviceName string) {
	// Use PowerShell with UAC elevation to start the service
	cmd := exec.Command("powershell", "-Command", 
		fmt.Sprintf("Start-Process 'sc.exe' -ArgumentList 'start',\"%s\" -Verb RunAs -Wait", serviceName))
	
	err := cmd.Run()
	if err != nil {
		log.Printf("Error starting %s: %v", serviceName, err)
		notifications.ShowNotification("Service Error", fmt.Sprintf("Failed to start %s - Administrator privileges required", serviceName))
	}else{
		notifications.ShowNotification("Service Started", fmt.Sprintf("%s started successfully", serviceName))
	}
}

func StopService(serviceName string) {
	// Use PowerShell with UAC elevation to stop the service
	cmd := exec.Command("powershell", "-Command", 
		fmt.Sprintf("Start-Process 'sc.exe' -ArgumentList 'stop',\"%s\" -Verb RunAs -Wait", serviceName))
	
	err := cmd.Run()
	if err != nil {
		log.Printf("Error stopping %s: %v", serviceName, err)
		notifications.ShowNotification("Service Error", fmt.Sprintf("Failed to stop %s - Administrator privileges required", serviceName))
	}
}

func RestartService(serviceName string) {
	StopService(serviceName)
	time.Sleep(2 * time.Second)
	StartService(serviceName)
}
