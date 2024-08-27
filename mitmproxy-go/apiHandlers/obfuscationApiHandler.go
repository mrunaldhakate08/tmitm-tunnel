package apiHandlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/utility"
	"net/http"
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

	UnObfuscatedFileNames := []string{"mo-r.js"} // mo-r.js file for all clipboard restriction
	for _, fileName := range UnObfuscatedFileNames {
		// Check existence of files in js/ directory
		filePath := filepath.Join(utility.GetWorkingDirectory()+"/serverComponents/resources/js", fileName)
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			// Make API call
			apiURL := envConfig.RetrieveServerConfig().ReverseProxyHost + "/api/generate-obfuscated-code"
			reqBody, err := json.Marshal(map[string]string{"data": fileName})
			if err != nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error encoding JSON:")
			}
			req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(reqBody))
			if err != nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error creating HTTP request:")
			}
			req.Header.Set("Authorization", envConfig.RetrieveAuthConfig().InternalApiKey)
			req.Header.Set("Content-Type", "application/json")

			client := &http.Client{}
			resp, err := client.Do(req)
			if err != nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error making API call:")
			}
			defer resp.Body.Close()

			// Check API response
			if resp.StatusCode == http.StatusOK {
				err = json.NewDecoder(resp.Body).Decode(&apiResp)
				if err != nil {
					go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error making API call:")
				}
				if apiResp.Code == 200 {
					// Write data to file in js/ directory
					err = ioutil.WriteFile(filePath, []byte(apiResp.Data), 0644)
					if err != nil {
						go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, err.Error(), "Error writing file")
					}
					go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, "File created with data from API.\n")
				} else {
					go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, apiResp.Message, "API failed with message:")
				}
			} else {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "apiHandlers/obfuscationApiHandler.go", "obfuscationApiHandler", "func ObfuscateJavaScriptCodes()", map[string]interface{}{}, apiResp.Status, "API call failed with status code: "+fmt.Sprint(resp.StatusCode))
			}
		}
	}
}
