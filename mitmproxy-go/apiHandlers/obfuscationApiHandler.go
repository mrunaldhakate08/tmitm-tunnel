package apiHandlers

import (
	"encoding/json"
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/utility"
	"mitmproxy-go/utility/httpUtility"
	"os"
	"path/filepath"
)

var apiResp struct {
	Status  string `json:"status"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

func ObfuscateJavaScriptCodes() {
	server_log_recorder.Info("Starting JavaScript obfuscation process")
	
	// Define the directory path
	jsDir := filepath.Join(utility.GetWorkingDirectory(), "serverComponents", "resources", "js")
	server_log_recorder.Debug("JavaScript directory path: %s", jsDir)

	// Check if the js/ directory exists, create it if not
	if err := os.MkdirAll(jsDir, 0755); err != nil {
		server_log_recorder.ErrorWithErr(err, "Failed to create JavaScript directory: %s", jsDir)
		return // Exit the function if there was an error creating the directory
	}
	server_log_recorder.Debug("JavaScript directory ready: %s", jsDir)

	UnObfuscatedFileNames := []string{"mo-cr.js", "mo-ctr.js", "mo-pr.js", "mo-cmr.js", "mo-tsr.js", "mo-pu.js"}
	server_log_recorder.Info("Processing %d JavaScript files for obfuscation", len(UnObfuscatedFileNames))
	
	successCount := 0
	failureCount := 0
	
	for _, fileName := range UnObfuscatedFileNames {
		server_log_recorder.Debug("Processing file: %s", fileName)
		
		// Define the file path
		filePath := filepath.Join(jsDir, fileName)
		server_log_recorder.Debug("Full file path: %s", filePath)

		// Make API call regardless of file existence
		apiURL := envConfig.RetrieveServerConfig().ReverseProxyHost + "/api/generate-obfuscated-code"
		reqBody := []byte(`{"data": "` + fileName + `"}`)
		apiHeaders := make(map[interface{}]interface{})
		apiHeaders["Authorization"] = envConfig.RetrieveAuthConfig().InternalApiKey
		apiHeaders["Content-Type"] = "application/json"
		
		server_log_recorder.Debug("Making API call to: %s", apiURL)
		apiRespBody := httpUtility.PostRequest(apiURL, reqBody, apiHeaders)

		if apiRespBody == nil {
			server_log_recorder.Error("API call failed for file: %s - No response body received", fileName)
			failureCount++
			continue // Skip to the next file if the API call fails
		}
		server_log_recorder.Debug("API response received for %s - Response body: %s", fileName, string(apiRespBody))

		err := json.Unmarshal(apiRespBody, &apiResp)
		if err != nil {
			server_log_recorder.ErrorWithErr(err, "Failed to unmarshal API response for file: %s", fileName)
			failureCount++
			continue // Skip to the next file if JSON unmarshalling fails
		}
		server_log_recorder.Debug("API response parsed for %s - Status: %s, Code: %d", fileName, apiResp.Status, apiResp.Code)

		// Check API response status
		if apiResp.Status != "success" || apiResp.Code != 200 {
			server_log_recorder.Warn("API returned non-success status for %s - Status: %s, Code: %d, Message: %s", 
				fileName, apiResp.Status, apiResp.Code, apiResp.Message)
		}

		// Write new content to the file (overwrite existing content)
		err = ioutil.WriteFile(filePath, []byte(apiResp.Data), 0644)
		if err != nil {
			server_log_recorder.ErrorWithErr(err, "Failed to write obfuscated file: %s", filePath)
			failureCount++
			continue // Skip to the next file if writing fails
		}
		
		server_log_recorder.Info("Successfully wrote obfuscated content to: %s", fileName)
		successCount++
	}
	
	server_log_recorder.Info("JavaScript obfuscation process completed - Success: %d, Failures: %d", successCount, failureCount)
	
	if failureCount > 0 {
		server_log_recorder.Warn("Some files failed to obfuscate - %d failures out of %d total files", failureCount, len(UnObfuscatedFileNames))
	}
}
