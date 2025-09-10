package odoo

import (
	"agent-mitmproxy-go/applications/applicationCustomResponseHandler"
	"agent-mitmproxy-go/applications/cookieManager"
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "agent-mitmproxy-go/serverComponents/restriction_handler"
	"agent-mitmproxy-go/utility"
	"net/http"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appName := ""

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().OdooAppKey, uuid, rcuid)
	if !access {
		server_log_recorder.WriteDebugLogForFlow(appName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
			"appName":  appName,
		}, "Access is restricted for the application.")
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
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, uuid, rcuid)
	}
	if access {
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
		server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{}, "CASB Request Cookie handling flow completed.")
	}
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appName := ""

	nonce := utility.GetApplicationNonce(flow, "odoo", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().OdooAppKey, uuid, rcuid)
	if !access {
		server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"host":  flow.Request.URL.Host,
			"cycle": "response",
		}, "Access is restricted for the application.")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, uuid, rcuid)
	}

	server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
		"host":  flow.Request.URL.Host,
		"cycle": "response",
	}, "Response cookie update flow initiated.")
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().OdooAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)

}

func OauthRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	funcName := "func OauthRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"

	accessToken, exists := utility.GetQueryParam(flow.Request.URL.RawQuery, "access_token", uuid, rcuid)
	if exists {
		server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
			"originalAccessToken": accessToken,
		}, "Original access token extracted from query parameters.")

		modifiedAccessToken, err := cipher_suite.DecryptXOR(accessToken, envConfig.CookieEncryptionKey)
		if err != nil {
			server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"originalAccessToken": accessToken,
			}, err.Error(), "Error occurred in decrypting access token.")
			return
		}

		updatedQuery, updated := utility.UpdateQueryParam(flow.Request.URL.RawQuery, "access_token", modifiedAccessToken, uuid, rcuid)
		if updated {
			flow.Request.URL.RawQuery = updatedQuery
			server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"modifiedAccessToken": modifiedAccessToken,
			}, "Access token successfully modified in query parameters.")
		} else {
			server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"originalAccessToken": accessToken,
				"modifiedAccessToken": modifiedAccessToken,
			}, "Failed to update access token in query parameters", "Error modifying OAuth request.")
		}
	}
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	funcName := "func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"samlResponse": samlResponse,
			}, err.Error(), "Error occurred in partitioning SAML.")

		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"samlResponse":      samlResponse,
				"samlResponseParts": samlResponseParts,
				"shiftAmount":       4,
			}, err.Error(), "Error occurred in rotating SAML.")

		}

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			flow.Request.Body = []byte(updatedValue)
		} else {
			server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/casbFlow.go", packageName, funcName, map[string]interface{}{
				"oldSamlResponse":     samlResponse,
				"samlResponseRotated": strings.Join(samlResponseRotated, ""),
				"updatedValueOfQuery": updatedValue,
				"updateSaml":          update,
				"shiftAmount":         4,
			}, err.Error(), "Error occurred in updating the SAML response in the body.")
		}
	}
}
