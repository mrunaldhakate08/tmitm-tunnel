package applicationCustomResponseHandler

import (
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"strconv"
	"strings"
)

var (
	packageName = "applicationCustomResponseHandler"
	filePath    = utility.GetWorkingDirectory() + "/applications/applicationCustomResponseHandler"
)

type ContentTypeMapping struct {
	AcceptPattern string
	ContentType   string
	StatusCode    int
	IsJSON        bool
}

var contentTypeMappings = []ContentTypeMapping{
	{
		AcceptPattern: "application/json",
		ContentType:   "application/json; charset=UTF-8",
		StatusCode:    403,
		IsJSON:        true,
	},
	{
		AcceptPattern: "text/plain",
		ContentType:   "text/plain; charset=UTF-8",
		StatusCode:    403,
		IsJSON:        false,
	},
	{
		AcceptPattern: "text/html",
		ContentType:   "text/html; charset=UTF-8",
		StatusCode:    403,
		IsJSON:        false,
	},
	{
		AcceptPattern: "application/xml",
		ContentType:   "application/xml; charset=UTF-8",
		StatusCode:    403,
		IsJSON:        false,
	},
}

// getContentTypeMapping finds the appropriate mapping based on Accept header
func getContentTypeMapping(acceptHeader string, isXHR bool) ContentTypeMapping {
	// If it's an XHR request or explicitly expects JSON, return JSON mapping
	if isXHR || strings.Contains(acceptHeader, "application/json") {
		return contentTypeMappings[0] // JSON mapping
	}

	// Check for specific content type patterns
	for _, mapping := range contentTypeMappings {
		if strings.Contains(acceptHeader, mapping.AcceptPattern) {
			return mapping
		}
	}

	// Default to HTML mapping
	return contentTypeMappings[3]
}

func ApplicationRestrictedResponseHandler(flow *proxy.Flow, errcontextMap map[string]string, templatePath string, uuid string, rcuid string) {
	funcName := "func ApplicationRestrictedResponseHandler(flow *proxy.Flow, errcontextMap map[string]string, templatePath string)"

	// Get the Accept header and check for XHR
	acceptHeader := flow.Request.Header.Get("Accept")
	isXHR := strings.Contains(flow.Request.Header.Get("X-Requested-With"), "XMLHttpRequest")

	// Get the appropriate content type mapping
	mapping := getContentTypeMapping(acceptHeader, isXHR)

	var bodyContent string

	if mapping.IsJSON {
		// For JSON requests, return structured error response
		bodyContent = `{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`
	} else {
		// For other content types, use the template
		data, err := ioutil.ReadFile(templatePath)
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/applicationRestrictedResponseHandler.go", packageName, funcName, map[string]interface{}{
				"templatePath": templatePath,
			}, err.Error(), "Error occurred while loading the error template path.")
			return
		}

		bodyContent = string(data)
		bodyContent = utility.ReplaceErrorContextValuesInTemplate(bodyContent, errcontextMap, uuid, rcuid)
	}

	statusCode := mapping.StatusCode

	if statusCodeStr, exists := errcontextMap["{ErrorCode}"]; exists {
		if parsedStatusCode, err := strconv.Atoi(statusCodeStr); err == nil {
			statusCode = parsedStatusCode
		}
	}
	response := proxy.Response{
		StatusCode: statusCode,
		Header:     http.Header{},
		Body:       []byte(bodyContent),
	}

	response.Header.Set("Content-Type", mapping.ContentType)

	flow.Response = &response

	go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Error response sent successfully.")
}
