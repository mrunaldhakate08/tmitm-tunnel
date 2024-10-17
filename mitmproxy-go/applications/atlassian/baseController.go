package atlassian

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"strings"
)

func BaseControllerAtlassian(flow *proxy.Flow, webCycleType string) {
	funcName := "func BaseControllerAtlassian(flow *proxy.Flow, webCycleType string)"
	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().AtlassianAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	if err != nil {
		jwtToken = nil

		go server_log_recorder.WriteErrorLog(casbAppName, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
		}, err.Error(), "Invalid JWT Access token found in the request.")

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().AtlassianAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
	} else {
		uuid, updateUuid := server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
		if updateUuid {
			flow.Request.Header.Set("MOUUID", uuid)
			flow.Request.Header.Set("MOUUID-Set-Value", "true")
		}
		rcuid, updateRcuid := server_log_recorder.GetRcuidValue(flow.Request.Header.Get("MORCUID"))
		if updateRcuid {
			flow.Request.Header.Set("MORCUID", rcuid)
		}

		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
		}, "Atlassian CASB flow initiated.")

		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, uuid, rcuid)
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
		"cycle": "request",
	}, "Atlassian Request flow initiated.")

	if flow.Request.URL.Host == "auth.atlassian.com" && strings.HasPrefix(flow.Request.URL.Path, "/login/callback") {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "request",
		}, "Atlassian SAML Request Modifier flow initiated.")

		SamlRequestModifier(flow, uuid, rcuid)
	}

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
		"cycle": "request",
	}, "Atlassian CASB Request flow initiated.")
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
		"cycle": "request",
	}, "Atlassian CASB Response flow initiated.")

	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
}
