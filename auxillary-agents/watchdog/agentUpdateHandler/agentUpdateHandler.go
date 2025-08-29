package agentUpdateHandler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"


	"watchdog-service/notifications"
	"watchdog-service/serviceControlHandler"
)


const (
	TOKEN_QUERY = 0x0008
	INSTALL_DIR = "C:\\Program Files (x86)\\miniorange-casb"
	MINIORANGE_DEVICE_MAC_AGENT_BINARY_NAME = "windows-device-mac.exe"
	MINIORANGE_CASB_AGENT_BINARY_NAME = "miniorange-casb-agent.exe"
	MINIORANGE_DEVICE_MAC_AGENT_SERVICE_NAME = "miniorange-device-mac-agent"
	MINIORANGE_CASB_AGENT_SERVICE_NAME = "miniorange-casb-agent"
	MO_GET_SERVICE_UPDATE_ENDPOINT = "https://proxy.miniorange.com/agent/get-service-update"
)


func UpdateMoServices(customerKey string, deviceMacAgentServiceName string, proxyServiceName string) (bool, error) {

	var updateEndpointResponse struct {
		CasbAgentUpdateEndpoint string `json:"casbAgentUpdateEndpoint"`
		DeviceMacAgentUpdateEndpoint string `json:"deviceMacAgentUpdateEndpoint"`
	}

	response, err := http.Get(MO_GET_SERVICE_UPDATE_ENDPOINT+"/"+customerKey)
	if err != nil {
		return false, fmt.Errorf("failed to get casb agent update endpoint: %v", err)
	}
	defer response.Body.Close()
	
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return false, fmt.Errorf("failed to read casb agent update endpoint: %v", err)
	}


	err = json.Unmarshal(body, &updateEndpointResponse)
	if err != nil {
		return false, fmt.Errorf("failed to unmarshal casb agent update endpoint: %v", err)
	}
	casbAgentUpdateEndpoint := updateEndpointResponse.CasbAgentUpdateEndpoint
	deviceMacAgentUpdateEndpoint := updateEndpointResponse.DeviceMacAgentUpdateEndpoint

	notifications.ShowNotification("miniOrange Update Service", "Updating miniOrange Services")


	_, err1 := updateBinary(MINIORANGE_DEVICE_MAC_AGENT_SERVICE_NAME, MINIORANGE_DEVICE_MAC_AGENT_BINARY_NAME, deviceMacAgentUpdateEndpoint)
	if err1 != nil {
		notifications.ShowNotification("miniOrange Services Update Failed", "Failed to update miniOrange Device Mac agent")
		return false, fmt.Errorf("failed to update miniOrange device mac agent: %v", err1)
	}

	_, err2 := updateBinary(MINIORANGE_CASB_AGENT_SERVICE_NAME, MINIORANGE_CASB_AGENT_BINARY_NAME, casbAgentUpdateEndpoint)
	if err2 != nil {
		notifications.ShowNotification("miniOrange Services Update Failed", "Failed to update miniOrange Casb agent")
		return false, fmt.Errorf("failed to update miniOrange casb agent: %v", err2)
	}

	notifications.ShowNotification("miniOrange Services Updated Successfully", "miniOrange Services updated to latest version")
	return true, nil
}




func updateBinary(serviceName string, binaryName string, updateEndpoint string) (bool, error) {
	
	tempFilePath, err := downloadUpdateFile(updateEndpoint)
	if err != nil {
		return false, fmt.Errorf("failed to download update file: %v", err)
	}

	fmt.Println("Update file downloaded successfully!", tempFilePath)


	serviceControlHandler.StopService(serviceName)
	time.Sleep(5 * time.Second)
	targetFile := filepath.Join(INSTALL_DIR, binaryName)


	if _, err := os.Stat(INSTALL_DIR); os.IsNotExist(err) {
		return false, fmt.Errorf("installation directory not found: %s", INSTALL_DIR)
	}

	err = updateFileWithElevation(tempFilePath, targetFile)
	if err != nil {
		return false, fmt.Errorf("failed to update file: %v", err)
	}

	serviceControlHandler.StartService(serviceName)

	return true, nil
}



func downloadUpdateFile(updateEndpoint string) (string, error) {

	// Create HTTP request to download the file
	response, err := http.Get(updateEndpoint)
	if err != nil {
		return "", fmt.Errorf("failed to download update file: %v", err)
	}
	defer response.Body.Close()

	// Check if download was successful
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to download: HTTP %d", response.StatusCode)
	}

	// Create temporary file name
	tempDir := os.TempDir()
	fileName := fmt.Sprintf("mo-temp-%d.exe", time.Now().Unix())
	tempFilePath := filepath.Join(tempDir, fileName)


	// Create the temporary file
	tempFile, err := os.Create(tempFilePath)
	if err != nil {
		return "", fmt.Errorf("failed to create temporary file: %v", err)
	}
	defer tempFile.Close()

	// Copy the downloaded content to the temporary file
	_, err = io.Copy(tempFile, response.Body)
	if err != nil {
		// Clean up on error
		os.Remove(tempFilePath)
		return "", fmt.Errorf("failed to save file: %v", err)
	}

	return tempFilePath, nil
}



func updateFileWithElevation(tempPath, targetPath string) error {
	// Build the PowerShell command
	psCommand := fmt.Sprintf(
		`Start-Process PowerShell -Verb RunAs -ArgumentList '-Command','Move-Item "%s" ''%s'' -Force; Write-Host Done'`,
		tempPath, targetPath,
	)
	// Run PowerShell with the command
	cmd := exec.Command("powershell", "-Command", psCommand)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

