package slack

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	appName := ""
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().SlackAppKey, uuid, rcuid)
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	funcName := "func SamlRequestModifier(flow *proxy.Flow)"

	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"request-body": string(flow.Request.Body),
		}, "Initiating SAML decryption process.")
	}
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			if envConfig.RetrieveServerConfig().EnableDebuggingMode {
				go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
					"samlResponse": samlResponse,
				}, err.Error(), "Error occurred in partitioning SAML.")
			}
		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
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

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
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

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	appName := ""

	nonce := utility.GetApplicationNonce(flow, "slack", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().SlackAppKey, uuid, rcuid)
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	headerInfo := serviceModels.NewHeaderInfo(flow)
	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
		}
	}
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().SlackAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			fmt.Println("Error occurred reading body.")
			return
		}
		if len(bodyBytes) > 0 {
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
		}
	}
}
