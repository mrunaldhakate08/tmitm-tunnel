package office365

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	loggerUtility "mitmproxy-go/loggerComponents/loggerUtility"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"net/http"
	"regexp"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appName := ""
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().Office365AppKey

	if isOffice365Domain(flow.Request.URL.Host) {
		appName = pathApplications(flow.Request.URL.Host)
	}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", "office365", uuid, rcuid)
	if !access {
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Restriction") {
			go server_log_recorder.WriteDebugLogForFlow(appName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"jwtToken": jwtToken,
				"appName":  appName,
			}, "Access is restricted for the application.")
		}

		if strings.Contains(flow.Request.Header.Get("Accept"), "application/json") {
			bodyContent := string(`{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`)
			response := proxy.Response{
				StatusCode: 403,
				Header:     http.Header{},
				Body:       []byte(bodyContent),
			}
			flow.Response = &response
			flow.Response.Header.Set("Content-Type", "application/json; charset=UTF-8")
			return
		}
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Cookie") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"host":  flow.Request.URL.Host,
				"cycle": "request",
			}, "Request cookie update flow initiated.")
		}
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt, uuid, rcuid)
	}
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appName := ""
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().Office365AppKey
	isOffice365TeamBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.microsoft\.com$`)
	isOffice365SharepointBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.sharepoint\.com$`)
	isOffice365OfficeLiveBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.officeapps\.live\.com$`)
	if isOffice365TeamBaseDomain.MatchString(flow.Request.URL.Host) || isOffice365SharepointBaseDomain.MatchString(flow.Request.URL.Host) || isOffice365OfficeLiveBaseDomain.MatchString(flow.Request.URL.Host) {
		appName = pathApplications(flow.Request.URL.Host)
	}

	nonce := utility.GetApplicationNonce(flow, "office365", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", "office365", uuid, rcuid)
	if !access {
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Restriction") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"jwtToken": jwtToken,
				"host":     flow.Request.URL.Host,
				"appName":  appName,
				"cycle":    "response",
			}, "Access is restricted for the application.")
		}
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	// Check if the request is for Microsoft Office or related services
	if strings.Contains(flow.Request.URL.Host, ".office.com") ||
		strings.Contains(flow.Request.URL.Host, "teams.microsoft.com") ||
		strings.Contains(flow.Request.URL.Host, ".sharepoint.com") ||
		strings.Contains(flow.Request.URL.Host, ".officeapps.live.com") {

		// Check if there's a RestrictionTemplate and it requires body injection
		if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
			// Create header information
			headerInfo := serviceModels.NewHeaderInfo(flow)
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Response") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"host":  flow.Request.URL.Host,
					"cycle": "response",
				}, "Response body substitution flow initiated.")
			}
			// Perform body substitution
			clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
			if exists {
				contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
				bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)
				utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			}
		}
	}
	if access {
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Cookie") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"host":  flow.Request.URL.Host,
				"cycle": "response",
			}, "Response cookie update flow initiated.")
		}
		cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().Office365AppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt, jwtToken.Expiry, uuid, rcuid)
	}
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	funcName := "func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().Office365AppKey
	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
		go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"request-body": string(flow.Request.Body),
		}, "Initiating SAML decryption process.")
	}

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"samlResponse": samlResponse,
			}, err.Error(), "Error occurred in partitioning SAML.")
		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"samlResponse":      samlResponse,
				"samlResponseParts": samlResponseParts,
				"shiftAmount":       4,
			}, err.Error(), "Error occurred in rotating SAML.")

			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"samlResponse": samlResponse,
				}, "Error occurred in rotating SAML.")
			}
		}

		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"oldSamlResponse":     samlResponse,
				"samlResponseRotated": strings.Join(samlResponseRotated, ""),
			}, "SAML Response is rotated successfully.")
		}

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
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

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	funcName := "bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte,uuid string,rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().Office365AppKey
	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/applicationRestrictedResponseHandler.go", packageName, funcName, map[string]interface{}{
				"bodySubstitution": "Error Decoding Response Body.",
			}, err.Error(), "Error occurred while reading body.")
			return
		}
		if len(bodyBytes) > 0 {
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Response") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{}, "Body substitution done successfully.")
			}
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
		}
	}
}
