package office365

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"net/http"
	"net/url"
	"strings"
)

func BaseControllerOffice365(flow *proxy.Flow, webCycleType string) {
	funcName := "func BaseControllerOffice365(flow *proxy.Flow, webCycleType string)"
	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().Office365AccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	var uuid string
	if jwtToken != nil {
		uuid = server_log_recorder.GetUuidValue(flow, jwtToken.Email)
	} else {
		uuid = server_log_recorder.GetUuidValue(flow, "")
	}
	rcuid := server_log_recorder.GetRcuidValue(flow)
	if err != nil {
		go server_log_recorder.WriteErrorLog(casbAppName, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
		}, err.Error(), "Invalid JWT Access token found in the request.")

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().Office365AppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
	} else {

		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, uuid, rcuid)
				server_log_recorder.SetUuidValue(flow, jwtToken.Email)
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "request",
		}, "Office365 Request flow initiated.")
	}
	refererDomain := ""
	referer := flow.Request.Header.Get("Referer")
	if referer != "" {
		refererURL, err := url.Parse(referer)
		if err == nil {
			refererDomain = refererURL.Hostname()
		}
	}

	ohpAuthCookie := flow.Request.Header.Get("Cookie")

	// Log the referer and domain
	if flow.Request.URL.Host == "www.office.com" && flow.Request.URL.Path == "/" && refererDomain == "login.microsoftonline.com" && !strings.Contains(ohpAuthCookie, "OhpAuth") {
		redirectURL := "https://www.office.com/login?ru=%2f"
		response := proxy.Response{
			StatusCode: 301, // OK status
			Header: http.Header{
				"Location": []string{redirectURL},
			},
		}
		flow.Response = &response
		return
	}

	if flow.Request.URL.Host == "login.microsoftonline.com" && strings.HasPrefix(flow.Request.URL.Path, "/login.srf") {
		if envConfig.RetrieveServerConfig().EnableDebuggingMode {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
				"cycle": "request",
			}, "Office365 SAML Request Modifier flow initiated.")
		}
		SamlRequestModifier(flow, uuid, rcuid)
	}
	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "request",
		}, "Office365 CASB Request flow initiated.")
	}
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "response",
		}, "Office365 CASB Response flow initiated.")
	}
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
}
