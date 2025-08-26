package atlassian

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"strings"
)

func BaseControllerAtlassian(flow *proxy.Flow, webCycleType string) {
	logger.Info("Starting Atlassian base controller for %s cycle, IP: %s, URL: %s", webCycleType, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host)

	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().AtlassianAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)

	logger.Debug("Extracted token value - Token: %s", tokenValue)

	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	sessionKey := flow.Request.Header.Get("mo-x-session-key")

	logger.Debug("Session key extracted - SessionKey: %s", sessionKey)

	var uuid string
	var updateUuid bool

	if jwtToken != nil {
		jwtToken.SessionKey = sessionKey
		uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
		logger.Debug("JWT token fetched successfully - JWTToken: %v, UUID: %s, UpdateUUID: %v", jwtToken, uuid, updateUuid)
	} else {
		uuid, updateUuid = "", false
		logger.Debug("No JWT token found, UUID processing skipped - TokenValue: %s", tokenValue)
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
		logger.Debug("Updated request headers with new UUID - UUID: %s, HeadersUpdated: %v", uuid, map[string]string{
			"MOUUID":           flow.Request.Header.Get("MOUUID"),
			"MOUUID-Set-Value": flow.Request.Header.Get("MOUUID-Set-Value"),
		})
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(flow.Request.Header.Get("MORCUID"))
	logger := logger.NewLoggerForRequest(rcuid, uuid)
	flow.Log = logger
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
		logger.Debug("Updated request headers with new RCUID - RCUID: %s, HeadersUpdated: %v", rcuid, map[string]string{
			"MORCUID": flow.Request.Header.Get("MORCUID"),
		})
	}

	if err != nil {

		logger.Error("Invalid JWT Access token found in the request - Token: %s, Error: %v", tokenValue, err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().AtlassianAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

	} else {
		logger.Info("JWT token validated successfully - Processing %s cycle for user: %s, IP: %s, URL: %s", webCycleType, jwtToken.Email, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		logger.Debug("JWT token details - JWTToken: %v, WebCycleType: %s", jwtToken, webCycleType)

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
					logger.Debug("Added UUID cookie to response header - CookieValue: %s, ResponseHeaders: %+v",
						uuidCookieValue, flow.Response.Header.Get("Set-Cookie"))
				}
			}
		}
	}
	logger.Info("Completed Atlassian base controller processing for %s cycle, IP: %s, URL: %s", webCycleType, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting Atlassian request handler")

	if flow.Request.URL.Host == "auth.atlassian.com" && strings.HasPrefix(flow.Request.URL.Path, "/login/callback") {
		logger.Info("Login condition met - Initiating SAML request modification, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		SamlRequestModifier(flow, uuid, rcuid)
	}

	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
	logger.Info("Completed Atlassian request handler processing, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Atlassian CASB Response flow initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
	logger.Info("Atlassian response handler processing completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
