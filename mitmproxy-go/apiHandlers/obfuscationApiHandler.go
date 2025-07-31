package apiHandlers

import (
	"encoding/json"
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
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
	logger.SetRequestID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
	logger.Info("Starting JavaScript obfuscation process")
	
	// Define the directory path
	jsDir := filepath.Join(utility.GetWorkingDirectory(), "serverComponents", "resources", "js")
	logger.Debug("JavaScript directory path: %s", jsDir)

	// Check if the js/ directory exists, create it if not
	if err := os.MkdirAll(jsDir, 0755); err != nil {
		logger.Debug("Failed to create JavaScript directory: %s", jsDir)
		logger.ErrorWithErr(err, "Error occurred while creating JavaScript directory: %s", jsDir)
		return // Exit the function if there was an error creating the directory
	}
	logger.Debug("JavaScript directory ready: %s", jsDir)

	UnObfuscatedFileNames := []string{"mo-cr.js", "mo-ctr.js", "mo-pr.js", "mo-cmr.js", "mo-tsr.js", "mo-pu.js"}
	logger.Info("Processing %d JavaScript files for obfuscation", len(UnObfuscatedFileNames))
	
	successCount := 0
	failureCount := 0
	
	for _, fileName := range UnObfuscatedFileNames {
		logger.Debug("Processing file: %s", fileName)
		
		// Define the file path
		filePath := filepath.Join(jsDir, fileName)
		logger.Debug("Full file path: %s", filePath)

		// Make API call regardless of file existence
		apiURL := envConfig.RetrieveServerConfig().ReverseProxyHost + "/api/generate-obfuscated-code"
		reqBody := []byte(`{"data": "` + fileName + `"}`)
		apiHeaders := make(map[interface{}]interface{})
		apiHeaders["Authorization"] = envConfig.RetrieveAuthConfig().InternalApiKey
		apiHeaders["Content-Type"] = "application/json"
		
		logger.Debug("Making API call to: %s", apiURL)
		apiRespBody := httpUtility.PostRequest(apiURL, reqBody, apiHeaders)

		if apiRespBody == nil {
			logger.Error("API call failed for file: %s - No response body received", fileName)
			failureCount++
			continue // Skip to the next file if the API call fails
		}
		logger.Debug("API response received for %s - Response body: %s", fileName, string(apiRespBody))

		err := json.Unmarshal(apiRespBody, &apiResp)
		if err != nil {
			logger.Debug("Failed to unmarshal API response for file: %s", fileName)
			logger.ErrorWithErr(err, "Error occurred while unmarshalling API response for file: %s", fileName)
			failureCount++
			continue // Skip to the next file if JSON unmarshalling fails
		}
		logger.Debug("API response parsed for %s - Status: %s, Code: %d", fileName, apiResp.Status, apiResp.Code)

		// Write new content to the file (overwrite existing content)
		err = ioutil.WriteFile(filePath, []byte(apiResp.Data), 0644)
		if err != nil {
			logger.Debug("Failed to write obfuscated file: %s", filePath)
			logger.ErrorWithErr(err, "Error occurred while writing obfuscated file: %s", filePath)
			failureCount++
			continue // Skip to the next file if writing fails
		}
		
		logger.Info("Successfully wrote obfuscated content to: %s", fileName)
		successCount++
	}
	
	logger.Info("JavaScript obfuscation process completed - Success: %d, Failures: %d", successCount, failureCount)
}
