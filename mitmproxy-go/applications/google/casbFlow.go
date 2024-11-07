package google

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	loggerUtility "mitmproxy-go/loggerComponents/loggingUtility"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	hostSelector := GoogleApplicationSelector{}
	appName := hostSelector.SelectApplication(flow.Request.URL.Host)
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().GoogleAppKey

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().GoogleAppKey, uuid, rcuid)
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
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Cookie") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{}, "CASB Request Cookie handling flow completed.")
		}
	}

}
func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	hostSelector := GoogleApplicationSelector{}
	appName := hostSelector.SelectApplication(flow.Request.URL.Host)
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().GoogleAppKey

	nonce := utility.GetApplicationNonce(flow, "google", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().GoogleAppKey, uuid, rcuid)
	if !access {
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Restriction") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"host":  flow.Request.URL.Host,
				"cycle": "response",
			}, "Access is restricted for the application.")
		}
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Response") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"host":  flow.Request.URL.Host,
				"cycle": "response",
			}, "Response body substitution flow initiated.")
		}
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
		}
	}

	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Cookie") {
		go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"host":  flow.Request.URL.Host,
			"cycle": "response",
		}, "Response cookie update flow initiated.")
	}
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().GoogleAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)

}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	funcName := "func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().GoogleAppKey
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

			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
				go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"samlResponse": samlResponse,
				}, "Error occurred in partitioning SAML.")
			}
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
	funcName := "func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte,uuid string,rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().GoogleAppKey
	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			fmt.Println("Error occurred reading body.")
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
