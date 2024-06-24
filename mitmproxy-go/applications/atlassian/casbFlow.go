package atlassian

import (
	"bytes"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"regexp"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appName := ""

	isAtlassianBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.atlassian\.net$`)
	if isAtlassianBaseDomain.MatchString(flow.Request.URL.Host) {
		appName = pathApplications(flow.Request.URL.Path)
	}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", "atlassian")
	if !access {
		if envConfig.RetrieveServerConfig().EnableDebuggingMode {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"jwtToken": jwtToken,
				"host":     flow.Request.URL.Host,
				"appName":  "",
				"cycle":    "request",
			}, "Access is restricted for the application.")
		} else {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"host":  flow.Request.URL.Host,
				"cycle": "request",
			}, "Access is restricted for the application.")
		}

		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}
	if access {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"host":  flow.Request.URL.Host,
			"cycle": "request",
		}, "Request cookie update flow initiated.")

		cookieManager.UpdateCASBRequestCookies(flow)
	}
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appName := ""

	isAtlassianBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.atlassian\.net$`)
	if isAtlassianBaseDomain.MatchString(flow.Request.URL.Host) {
		appName = pathApplications(flow.Request.URL.Path)
	}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", "atlassian")
	if !access {
		if envConfig.RetrieveServerConfig().EnableDebuggingMode {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"jwtToken": jwtToken,
				"host":     flow.Request.URL.Host,
				"appName":  "",
				"cycle":    "response",
			}, "Access is restricted for the application.")
		} else {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"host":  flow.Request.URL.Host,
				"cycle": "response",
			}, "Access is restricted for the application.")
		}
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)

		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"host":  flow.Request.URL.Host,
			"cycle": "response",
		}, "Response body substitution flow initiated.")

		UpdateHeaders(flow)
		bodySubstitution(flow, headerInfo, RestrictionTemplate.BodyInjection, uuid, rcuid)
	}

	if access {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"host":  flow.Request.URL.Host,
			"cycle": "response",
		}, "Response cookie update flow initiated.")
		cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().AtlassianAppKey)
	}
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	funcName := "func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"

	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"request-body": string(flow.Request.Body),
		}, "Initiating SAML decryption process.")
	}

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse")
	if exists {
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10)
		if err != nil {
			if envConfig.RetrieveServerConfig().EnableDebuggingMode {
				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"samlResponse": samlResponse,
				}, err.Error(), "Error occurred in partitioning SAML.")
			}
		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4)
		if err != nil {
			if envConfig.RetrieveServerConfig().EnableDebuggingMode {
				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"samlResponse":      samlResponse,
					"samlResponseParts": samlResponseParts,
					"shiftAmount":       4,
				}, err.Error(), "Error occurred in rotating SAML.")
			} else {
				go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"samlResponse": samlResponse,
				}, "Error occurred in rotating SAML.")
			}
		}

		if envConfig.RetrieveServerConfig().EnableDebuggingMode {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"oldSamlResponse":     samlResponse,
				"samlResponseRotated": strings.Join(samlResponseRotated, ""),
			}, "SAML Response is rotated successfully.")
		}

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""))
		if update {
			if envConfig.RetrieveServerConfig().EnableDebuggingMode {
				go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"oldSamlResponse":     samlResponse,
					"samlResponseRotated": strings.Join(samlResponseRotated, ""),
					"updatedValueOfQuery": updatedValue,
				}, "Updated the SAML Response successfully.")
			}
			flow.Request.Body = []byte(updatedValue)
		} else {
			go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"oldSamlResponse":     samlResponse,
				"samlResponseRotated": strings.Join(samlResponseRotated, ""),
				"updatedValueOfQuery": updatedValue,
				"updateSaml":          update,
				"shiftAmount":         4,
			}, err.Error(), "Error occurred in updating the SAML response in the body.")
		}
	}
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte, uuid string, rcuid string) {
	funcName := "func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte, uuid string, rcuid string)"
	contentType := headerInfo.ContentType
	if strings.Contains(contentType, "text") || strings.Contains(contentType, "html") || strings.Contains(contentType, "javascript") {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo)
		if err != nil {
			if envConfig.RetrieveServerConfig().EnableDebuggingMode {
				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"contentType": contentType,
					"bodyBytes":   string(bodyBytes),
				}, err.Error(), "Error occurred in decoding response body.")
			} else {
				if envConfig.RetrieveServerConfig().EnableDebuggingMode {
					go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{}, err.Error(), "Error occurred in decoding response body.")
				}
			}
			return
		}
		if len(bodyBytes) > 0 {
			for replacement := range replacementBodyByteArr {
				bodyBytes = bytes.ReplaceAll(bodyBytes, []byte("</html>"), replacementBodyByteArr[replacement])
			}
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{}, "Body substitution done successfully.")
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo)
		}
	}
}

func UpdateHeaders(flow *proxy.Flow) {
	csp := flow.Response.Header.Get("Content-Security-Policy")
	proxyHost := envConfig.RetrieveServerConfig().ReverseProxyHost

	if strings.TrimSpace(csp) != "" {
		csp = AddAdditionalSiteToCSP(csp, proxyHost)
	} else {
		// Set a default CSP header
		defaultCSP := "default-src 'self'; script-src 'self';"
		csp = AddAdditionalSiteToCSP(defaultCSP, proxyHost)
	}
	modifiedCSP := strings.ReplaceAll(csp, "'strict-dynamic'", "")
	flow.Response.Header.Set("Content-Security-Policy", modifiedCSP)
}

// Helper function to add an additional site to the CSP
func AddAdditionalSiteToCSP(csp, proxyHost string) string {
	// Find the `script-src` directive
	scriptSrcRegex := regexp.MustCompile(`script-src [^;]+`)
	scriptSrcMatch := scriptSrcRegex.FindString(csp)
	if scriptSrcMatch == "" {
		// If `script-src` is not found, add it to the CSP
		return csp + " script-src 'self' " + proxyHost + ";"
	}

	// Add the proxy host and additional site to the `script-src` directive
	updatedScriptSrc := scriptSrcMatch + " " + proxyHost

	// Replace the old `script-src` directive with the updated one
	return scriptSrcRegex.ReplaceAllString(csp, updatedScriptSrc)
}
