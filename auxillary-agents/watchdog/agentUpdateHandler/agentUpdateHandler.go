package agentUpdateHandler

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	// "runtime"
	// "syscall"
	"time"
	// "unsafe"

	"watchdog-service/notifications"
	"watchdog-service/serviceControlHandler"
)

// Windows API constants for elevation checking
const (
	TOKEN_QUERY = 0x0008
)

func UpdateAgent(customerKey string, deviceMacAgentServiceName string, proxyServiceName string) (bool, error) {
	fmt.Println("Starting agent update process...")


	// Step 1: Download update file
	updateEndpoint := "https://reverse-proxy-test-bucket.s3.us-east-1.amazonaws.com/customers/windows-device-mac.exe"
	
	updateFilePath, err := downloadUpdateFile(updateEndpoint)
	if err != nil {
		return false, fmt.Errorf("failed to download update file: %v", err)
	}

	fmt.Println("Update file downloaded successfully!", updateFilePath)

	// Step 2: Stop services
	fmt.Println("Stopping services...")
	serviceControlHandler.StopService("miniorange-casb-agent")
	serviceControlHandler.StopService("miniorange-device-mac-agent")
	
	// Wait for services to fully stop
	time.Sleep(5 * time.Second)

	// Step 3: Update files
	installDir := "C:\\Program Files (x86)\\miniorange-casb"
	targetFile := filepath.Join(installDir, "windows-device-mac-v1.exe")
	
	// // Verify installation directory exists
	// if _, err := os.Stat(installDir); os.IsNotExist(err) {
	// 	return false, fmt.Errorf("installation directory not found: %s", installDir)
	// }

	// Create backup
	// backupFile := targetFile + ".backup"
	// if _, err := os.Stat(targetFile); err == nil {
	// 	fmt.Printf("Creating backup: %s\n", backupFile)
	// 	err = os.Rename(targetFile, backupFile)
	// 	if err != nil {
	// 		return false, fmt.Errorf("failed to create backup: %v", err)
	// 	}
	// }

	// Move update file to target location
	// fmt.Printf("Installing update: %s -> %s\n", updateFilePath, targetFile)
	// err = os.Rename(updateFilePath, targetFile)
	// if err != nil {
	// 	// Restore backup on failure
	// 	if _, backupExists := os.Stat(backupFile); backupExists == nil {
	// 		os.Rename(backupFile, targetFile)
	// 	}
	// 	return false, fmt.Errorf("failed to install update: %v", err)
	// }

	// Clean up backup
	// if _, err := os.Stat(backupFile); err == nil {
	// 	os.Remove(backupFile)
	// }

	fmt.Println("updating file with elevation", updateFilePath, targetFile)
	err = updateFileWithElevation(updateFilePath, targetFile)
	if err != nil {
		return false, fmt.Errorf("failed to update file: %v", err)
	}

	// Step 4: Start services
	fmt.Println("Starting services...")
	serviceControlHandler.StartService("miniorange-device-mac-agent")
	serviceControlHandler.StartService("miniorange-casb-agent")

	notifications.ShowNotification("Update Successful", "miniOrange CASB Agent updated successfully")
	fmt.Println("Agent update completed successfully!")
	return true, nil
}

func downloadUpdateFile(updateEndpoint string) (string, error) {
	fmt.Printf("Downloading update file from: %s\n", updateEndpoint)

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

	fmt.Printf("Saving update file to: %s\n", tempFilePath)

	// Create the temporary file
	tempFile, err := os.Create(tempFilePath)
	if err != nil {
		return "", fmt.Errorf("failed to create temporary file: %v", err)
	}
	defer tempFile.Close()

	// Copy the downloaded content to the temporary file
	bytesWritten, err := io.Copy(tempFile, response.Body)
	if err != nil {
		// Clean up on error
		os.Remove(tempFilePath)
		return "", fmt.Errorf("failed to save file: %v", err)
	}

	fmt.Printf("Successfully downloaded %d bytes to: %s\n", bytesWritten, tempFilePath)
	return tempFilePath, nil
}

// Instead of os.Rename, use copy + delete for better error handling
func copyFile(src, dst string) error {
	sourceFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	destFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destFile.Close()

	_, err = io.Copy(destFile, sourceFile)
	if err != nil {
		return err
	}

	// Remove source file after successful copy
	return os.Remove(src)
}

func updateFileWithElevation(updateFilePath, targetPath string) error {
	// Stop services first
	// serviceControlHandler.StopService("miniorange-casb-agent")
	// serviceControlHandler.StopService("miniorange-device-mac-agent")
	// time.Sleep(5 * time.Second)
	
	// Use Copy-Item with -Force (works better for overwriting)

	
	psScript := fmt.Sprintf(`
if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
	Write-Host "Requesting administrator privileges..."
	Start-Process PowerShell -Verb RunAs -ArgumentList @(
		"-NoExit",
		"-Command",
		"Remove-Item '%s' -Force; Move-Item '%s' '%s' -Force; Write-Host 'Done'"
	)
	exit
} else {
	Remove-Item '%s' -Force
	Move-Item '%s' '%s' -Force
	Write-Host "File updated successfully"
}
`, targetPath, updateFilePath, targetPath, targetPath, updateFilePath, targetPath)


	

	cmd := exec.Command("powershell", "-Command", psScript)
	return cmd.Run()
}
