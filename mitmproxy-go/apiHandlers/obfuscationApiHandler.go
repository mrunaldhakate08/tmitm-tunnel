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
	// Define the directory path
	jsDir := filepath.Join(utility.GetWorkingDirectory(), "serverComponents", "resources", "js")

	// Check if the js/ directory exists, create it if not
	if err := os.MkdirAll(jsDir, 0755); err != nil {
		go server_log_recorder.WriteErrorLog(
			envConfig.RetrieveStaticEnvConfig().ServerOperationName,
			envConfig.RetrieveStaticEnvConfig().ServerOperationsId,
			envConfig.RetrieveStaticEnvConfig().ServerOperationsId,
			"apiHandlers/obfuscationApiHandler.go",
			"obfuscationApiHandler",
			"func ObfuscateJavaScriptCodes()",
			map[string]interface{}{},
			err.Error(),
			"Error creating js directory")
		return // Exit the function if there was an error creating the directory
	}

	UnObfuscatedFileNames := []string{"mo-cr.js", "mo-ctr.js", "mo-pr.js", "mo-cmr.js", "mo-tsr.js", "mo-pu.js"}
	for _, fileName := range UnObfuscatedFileNames {
		// Define the file path
		filePath := filepath.Join(jsDir, fileName)

		// Make API call regardless of file existence
		apiURL := envConfig.RetrieveServerConfig().ReverseProxyHost + "/api/generate-obfuscated-code"
		reqBody := []byte(`{"data": "` + fileName + `"}`)
		apiHeaders := make(map[interface{}]interface{})
		apiHeaders["Authorization"] = envConfig.RetrieveAuthConfig().InternalApiKey
		apiHeaders["Content-Type"] = "application/json"
		apiRespBody := httpUtility.PostRequest(apiURL, reqBody, apiHeaders)

		if apiRespBody == nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, "Error making API call", "Error making API call")
			continue // Skip to the next file if the API call fails
		}

		err := json.Unmarshal(apiRespBody, &apiResp)
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error unmarshalling API response:")
			continue // Skip to the next file if JSON unmarshalling fails
		}

		// Write new content to the file (overwrite existing content)
		err = ioutil.WriteFile(filePath, []byte(apiResp.Data), 0644)
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error writing file")
			continue // Skip to the next file if writing fails
		}

		go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, "File overwritten with data from API.")
	}
}
