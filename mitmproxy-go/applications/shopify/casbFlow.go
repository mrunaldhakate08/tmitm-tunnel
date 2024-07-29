package shopify

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/utility"
	"strings"
)

func HandleShopifyCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleShopifyCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "", "request", envConfig.RetrieveStaticEnvConfig().ShopifyAppKey)
	if !access {
		if envConfig.RetrieveServerConfig().EnableDebuggingMode {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"jwtToken": jwtToken,
				"appName":  "",
			}, "Access is restricted for the application.")
		}
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}

	cookieManager.UpdateCASBRequestCookies(flow)

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{}, "CASB Request handling flow completed.")
}

func HandleShopifyCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().ShopifyAppKey, jwtToken.Expiry)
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
