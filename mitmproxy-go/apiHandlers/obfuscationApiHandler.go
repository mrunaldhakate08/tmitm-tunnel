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

	UnObfuscatedFileNames := []string{"mo-cr.js", "mo-ctr.js", "mo-pr.js", "mo-cmr.js", "mo-tsr.js", "mo-pu.js"}
	for _, fileName := range UnObfuscatedFileNames {
		// Check existence of files in js/ directory
		filePath := filepath.Join(utility.GetWorkingDirectory()+"/serverComponents/resources/js", fileName)
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			// Make API call
			apiURL := envConfig.RetrieveServerConfig().ReverseProxyHost + "/api/generate-obfuscated-code"
			reqBody := []byte(`{"data": "` + fileName + `"}`)
			apiHeaders := make(map[interface{}]interface{})
			apiHeaders["Authorization"] = envConfig.RetrieveAuthConfig().InternalApiKey
			apiHeaders["Content-Type"] = "application/json"
			apiRespBody := httpUtility.PostRequest(apiURL, reqBody, apiHeaders)
			if apiRespBody == nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error making API call")
			}
			err = json.Unmarshal(apiRespBody, &apiResp)
			if err != nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error making API call:")
			}
			err = ioutil.WriteFile(filePath, []byte(apiResp.Data), 0644)
			if err != nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error writing file")
			}
			go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, "File created with data from API.")

		}
	}
}
