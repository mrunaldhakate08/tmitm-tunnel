package applicationCustomResponseHandler

import (
	"io/ioutil"
	"mitmproxy-go/loggerComponents/logger"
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
		logger.Debug("XHR request or JSON accept header detected - Using JSON mapping")
		return contentTypeMappings[0] // JSON mapping
	}

	// Check for specific content type patterns
	for _, mapping := range contentTypeMappings {
		if strings.Contains(acceptHeader, mapping.AcceptPattern) {
			logger.Debug("Content type mapping found - Pattern: %s, Content-Type: %s", mapping.AcceptPattern, mapping.ContentType)
			return mapping
		}
	}

	// Default to HTML mapping
	logger.Debug("No specific content type pattern found - Using default HTML mapping")
	return contentTypeMappings[3]
}

func ApplicationRestrictedResponseHandler(flow *proxy.Flow, errcontextMap map[string]string, templatePath string, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	
	logger.Info("Starting application restricted response handler")
	logger.Debug("Request details - Method: %s, URL: %s, Accept: %s", 
		flow.Request.Method, 
		flow.Request.URL.String(), 
		flow.Request.Header.Get("Accept"))

	// Get the Accept header and check for XHR
	acceptHeader := flow.Request.Header.Get("Accept")
	isXHR := strings.Contains(flow.Request.Header.Get("X-Requested-With"), "XMLHttpRequest")

	logger.Debug("Request analysis - Accept header: %s, IsXHR: %t", acceptHeader, isXHR)

	// Get the appropriate content type mapping
	mapping := getContentTypeMapping(acceptHeader, isXHR)
	logger.Debug("Selected content type mapping - Content-Type: %s, StatusCode: %d, IsJSON: %t", 
		mapping.ContentType, mapping.StatusCode, mapping.IsJSON)

	var bodyContent string

	if mapping.IsJSON {
		// For JSON requests, return structured error response
		bodyContent = `{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`
		logger.Debug("Using JSON error response template")
	} else {
		// For other content types, use the template
		logger.Debug("Loading template from path: %s", templatePath)
		data, err := ioutil.ReadFile(templatePath)
		if err != nil {
			logger.Debug("Failed to load error template from path: %s", templatePath)
			logger.ErrorWithErr(err, "Error occurred while loading error template from path: %s", templatePath)
			return
		}

		bodyContent = string(data)
		logger.Debug("Template loaded successfully - BodyContent: %s", bodyContent)
		
		bodyContent = utility.ReplaceErrorContextValuesInTemplate(bodyContent, errcontextMap, uuid, rcuid)
		logger.Debug("Template context values replaced successfully - BodyContent: %s", bodyContent)
	}

	statusCode := mapping.StatusCode

	if statusCodeStr, exists := errcontextMap["{ErrorCode}"]; exists {
		logger.Debug("Custom error code found in context: %s", statusCodeStr)
		if parsedStatusCode, err := strconv.Atoi(statusCodeStr); err == nil {
			statusCode = parsedStatusCode
			logger.Debug("Using custom status code: %d", statusCode)
		} else {
			logger.ErrorWithErr(err, "Error occurred while parsing custom status code: %s", statusCodeStr)
			logger.Debug("Failed to parse custom status code '%s' - Using default: %d", statusCodeStr, statusCode)
		}
	} else {
		logger.Debug("No custom error code found - Using default status code: %d", statusCode)
	}
	
	response := proxy.Response{
		StatusCode: statusCode,
		Header:     http.Header{},
		Body:       []byte(bodyContent),
	}

	response.Header.Set("Content-Type", mapping.ContentType)
	logger.Debug("Response headers set - Content-Type: %s", mapping.ContentType)

	flow.Response = &response

	logger.Debug("Application restricted response sent successfully - Response: %+v", flow.Response)
	logger.Info("Application restricted response sent successfully")
}
