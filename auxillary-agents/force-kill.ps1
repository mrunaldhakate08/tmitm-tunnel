# Ensure errors don't terminate the script
$ErrorActionPreference = "Continue"

function Stop-And-DeleteService($serviceName) {
    Write-Host "Checking service: $serviceName"
    $serviceInfo = sc.exe queryex $serviceName | Out-String
    if ($serviceInfo -match "PID\s*:\s*(\d+)") {
        $procId = $Matches[1]
        if ($procId -ne 0) {
            Write-Host "Killing process with PID: $procId"
            try { taskkill /F /PID $procId } catch { Write-Host "Failed to kill PID $procId" }
        }
    }
    Write-Host "Deleting service: $serviceName"
    try { sc.exe delete $serviceName } catch { Write-Host "Failed to delete $serviceName" }
}

function Kill-ProcessOnPort($port) {
    Write-Host "Checking process on port: $port"
    $netstat = netstat -ano | Select-String ":$port\s"
    if ($netstat) {
        $procId = ($netstat -split "\s+")[-1]
        Write-Host "Killing process with PID: $procId on port $port"
        try { taskkill /F /PID $procId } catch { Write-Host "Failed to kill PID $procId on port $port" }
    } else {
        Write-Host "No process found on port $port"
    }
}

function Uninstall-Program($programName) {
    # Get the uninstall string from registry
    $app = Get-ItemProperty `
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like "miniOrange Secure Trust Agent*" }

    if (-not $app) {
        $app = Get-ItemProperty `
            "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" `
            -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like "miniOrange Secure Trust Agent*" }
    }

    if ($app) {
        Write-Host "Found: $($app.DisplayName)"
        Write-Host "Uninstalling..."
        
        # Run uninstall string silently
        Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "$($app.UninstallString) /quiet /norestart" -Wait
        
        Write-Host "Uninstall completed."
    } else {
        Write-Host "miniOrange Secure Trust Agent not found."
    }
}

# Run tasks
Stop-And-DeleteService "miniorange-casb-agent"
Stop-And-DeleteService "miniorange-device-mac-agent"
Kill-ProcessOnPort 8004
Kill-ProcessOnPort 8438
# Uninstall-Program "miniOrange Secure Trust Agent"

Write-Host "`nAll tasks completed."
Read-Host "Press ENTER to exit"
