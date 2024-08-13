package scriptsinjection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func ScriptInjections(flow *proxy.Flow, findbytes, bodyBytes []byte, replacementBodyByteArr [][]byte) []byte {
	for replacement := range replacementBodyByteArr {
		bodyBytes = bytes.ReplaceAll(bodyBytes, findbytes, replacementBodyByteArr[replacement])
	}
	updateHeaders(flow)
	return bodyBytes
}

func updateHeaders(flow *proxy.Flow) {
	updateCSPHeaders(flow)
}

func updateCSPHeaders(flow *proxy.Flow) {
	csp := flow.Response.Header.Get("Content-Security-Policy")
	proxyHost := envConfig.RetrieveServerConfig().ReverseProxyHost
	if strings.TrimSpace(csp) != "" {
		scriptSrcRegex := regexp.MustCompile(`script-src [^;]+`)
		scriptSrcMatch := scriptSrcRegex.FindString(csp)

		// Add the proxy host to the `script-src` directive
		updatedScriptSrc := scriptSrcMatch + " " + proxyHost + " 'nonce-" + envConfig.RetrieveAuthConfig().InjectedScriptNonceKey + "'"
		// Replace the old `script-src` directive with the updated one
		csp = scriptSrcRegex.ReplaceAllString(csp, updatedScriptSrc)
	}

	modifiedCSP := strings.ReplaceAll(csp, "'strict-dynamic'", "")
	flow.Response.Header.Set("Content-Security-Policy", modifiedCSP)
}

var apiResp struct {
	Status  string `json:"status"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

func ObfuscateJavaScriptCodes() {

	fileName := "mo-r.js"
	// Check existence of files in js/ directory
	filePath := filepath.Join(GetWorkingDirectory()+"/resources/js", fileName)
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		// Make API call
		apiURL := envConfig.RetrieveServerConfig().ReverseProxyHost + "/api/generate-obfuscated-code"
		reqBody, err := json.Marshal(map[string]string{"data": fileName})
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, err.Error(),"Error encoding JSON:")
		}
		req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(reqBody))
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, err.Error(),"Error creating HTTP request:")
		}
		req.Header.Set("Authorization", envConfig.RetrieveAuthConfig().InternalApiKey)
		req.Header.Set("Content-Type", "application/json")

		client := &http.Client{}
		resp, err := client.Do(req)
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, err.Error(),"Error making API call:")
		}
		defer resp.Body.Close()

		// Check API response
		if resp.StatusCode == http.StatusOK {
			err = json.NewDecoder(resp.Body).Decode(&apiResp)
			if err != nil {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, err.Error(),"Error making API call:")
			}
			if apiResp.Code == 200 {
				// Write data to file in js/ directory
				err = ioutil.WriteFile(filePath, []byte(apiResp.Data), 0644)
				if err != nil {
					go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, err.Error(),"Error writing file")
				}
				go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, "File created with data from API.\n")
			} else {
				go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, apiResp.Message,"API failed with message:")
			}
		} else {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, apiResp.Status,"API call failed with status code:")
		}
	}
}

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}

func ReadFileAsString(filePath string) (string, error) {
	// Read the entire file content
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", err
	}

	// Convert the byte slice to a string and return
	return string(data), nil
}
