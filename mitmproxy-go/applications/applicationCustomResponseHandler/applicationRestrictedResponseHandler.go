package applicationCustomResponseHandler

import (
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
)

var (
	packageName = "applicationCustomResponseHandler"
	filePath    = utility.GetWorkingDirectory() + "/applications/applicationCustomResponseHandler"
)

func ApplicationRestrictedResponseHandler(flow *proxy.Flow, errcontextMap map[string]string, templatePath string, uuid string, rcuid string) {
	funcName := "func ApplicationRestrictedResponseHandler(flow *proxy.Flow, errcontextMap map[string]string, templatePath string)"

	// Read the file into a byte slice
	data, err := ioutil.ReadFile(templatePath)
	if err != nil {
		go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/applicationRestrictedResponseHandler.go", packageName, funcName, map[string]interface{}{
			"templatePath": templatePath,
		}, err.Error(), "Error occurred while loading the error template path.")

	}

	// Convert byte slice to string, if you need the HTML as a string
	bodyContent := string(data)

	//Replace the values in error template
	bodyContent = utility.ReplaceErrorContextValuesInTemplate(bodyContent, errcontextMap, uuid, rcuid)

	// Create a new response
	response := proxy.Response{
		StatusCode: 200, // OK status
		Header:     http.Header{},
		Body:       []byte(bodyContent),
	}

	// Set some sample headers
	response.Header.Set("Content-Type", "text/html; charset=UTF-8")

	flow.Response = &response

	go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Error response sent successfully.")
}
