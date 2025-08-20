package valgenesis

import (
	"agent-mitmproxy-go/applications/applicationCustomResponseHandler"
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/services"
	"agent-mitmproxy-go/storage/localStorage"
	"strings"
)

func BaseControllerValgenesis(flow *proxy.Flow, webCycleType string) {
	funcName := "func BaseControllerValgenesis(flow *proxy.Flow, webCycleType string)"
	token := services.AuthToken{Flow: flow, SessionKey: flow.Request.Header.Get("mo-x-session-key")}
	tokenValue := token.GetTokenValue(envConfig.AccessTokenKey+"-"+strings.ToUpper(envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey), envConfig.RetrieveAuthConfig().AuthTokenHeaderName)

	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	sessionKey := flow.Request.Header.Get("mo-x-session-key")

	var uuid string
	var updateUuid bool

	if jwtToken != nil {
		jwtToken.SessionKey = sessionKey
		uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
	} else {
		uuid, updateUuid = "", false
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(flow.Request.Header.Get("MORCUID"))
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
	}

	if err != nil {
		jwtToken = nil
		server_log_recorder.WriteErrorLog(casbAppName, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
			tokenValue: tokenValue,
			"ip":       localStorage.DeviceIp(),
		}, err.Error(), "Invalid JWT Access token found in the request.")

		errContextMap := map[string]string{
			"{ErrorCode}": "401",
			"{h1}":        "Un-Authorized Access",
			"{p1}":        "Access to this resource denied due to invalid session!",
			"{p2}":        `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, uuid, rcuid)
	} else {

		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, uuid, rcuid)
				uuidCookieValue := server_log_recorder.SetUuidValue(jwtToken.Email, flow.Request.URL.Host, flow.Request.Header.Get("MOUUID-Set-Value"), flow.Request.Header.Get("MOUUID"))
				if uuidCookieValue != "" {
					flow.Response.Header.Add("Set-Cookie", uuidCookieValue)
				}
			}
		}
	}
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
		"cycle": "request",
	}, "Valgenesis Request flow initiated.")
	if loginCondition(flow) {
		go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "request",
		}, "Valgenesis SAML Request Modifier flow initiated.")
		SamlRequestModifier(flow, uuid, rcuid)
	}
	go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
		"cycle": "request",
	}, "Valgenesis CASB Request flow initiated.")
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
		"cycle": "response",
	}, "Valgenesis CASB Response flow initiated.")
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
}
