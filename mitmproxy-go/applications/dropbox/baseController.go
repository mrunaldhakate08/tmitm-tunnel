package dropbox

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
)

func BaseControllerDropbox(flow *proxy.Flow, webCycleType string) {
	logger.Info("Starting Dropbox base controller for %s cycle", webCycleType)

	logger.Debug("Request details - Method: %s, URL: %s, Host: %s, User-Agent: %s, Body: %d bytes", 
		flow.Request.Method, 
		flow.Request.URL.String(),
		flow.Request.URL.Host, 
		flow.Request.Header.Get("User-Agent"),
		len(flow.Request.Body))

	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().DropboxAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	
	logger.Debug("Extracted token value - Token: %s, Key: %s", 
		tokenValue, envConfig.RetrieveStaticEnvConfig().DropboxAccessTokenKey)

	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	sessionKey := flow.Request.Header.Get("mo-x-session-key")

	logger.Debug("Session key extracted - Session Key: %s", sessionKey)

	var uuid string
	var updateUuid bool

	if jwtToken != nil {
		jwtToken.SessionKey = sessionKey
		uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
		
		logger.Debug("JWT token valid - Email: %s, UUID: %s, UpdateUUID: %v", 
			jwtToken.Email, uuid, updateUuid)
	} else {
		uuid, updateUuid = "", false
		logger.Debug("No JWT token found, UUID processing skipped")
	}

	if uuid != "" {
		logger.SetRequestID(uuid)
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
		logger.Debug("Updated request headers with new UUID: %s", uuid)
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(flow.Request.Header.Get("MORCUID"))
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
		logger.Debug("Updated request headers with new RCUID: %s", rcuid)
	}

	if err != nil {
		jwtToken = nil
		logger.ErrorWithErr(err, "Invalid JWT Access token found in the request - Token: %s", tokenValue)
		
		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().DropboxAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		logger.Info("Unauthorized access attempt - JWT validation failed: %v, Request ID: %s", err, uuid)
		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
	} else {
		logger.Info("JWT token validated successfully - Processing %s cycle for user: %s", 
			webCycleType, jwtToken.Email)

		logger.Debug("JWT token details JwtToken: %+v", jwtToken)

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
					logger.Debug("Added UUID cookie to response - Value: %s", uuidCookieValue)
				}
			}
		}
	}

	logger.Info("Completed Dropbox base controller processing for %s cycle", webCycleType)
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)

	logger.Info("Starting Dropbox request handler - Method: %s, URL: %s, User: %s, Request ID: %s", 
		flow.Request.Method, flow.Request.URL.String(), jwtToken.Email, uuid)

	if loginCondition(flow) {
		logger.Info("Login condition met - Initiating SAML request modification")
		SamlRequestModifier(flow, uuid, rcuid)
	}

	logger.Info("Dropbox CASB Request flow initiated - Cycle: request")
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)

	logger.Info("Completed Dropbox request handler processing")
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)

	logger.Info("Starting Dropbox response handler - Method: %s, URL: %s, User: %s, Request ID: %s", 
		flow.Request.Method, flow.Request.URL.String(), jwtToken.Email, uuid)
	
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)

	logger.Info("Completed Dropbox response handler processing")
}
