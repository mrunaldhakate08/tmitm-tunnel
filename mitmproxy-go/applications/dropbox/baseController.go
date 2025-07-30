package dropbox

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
)

func BaseControllerDropbox(flow *proxy.Flow, webCycleType string) {
	server_log_recorder.SetRequestID("pending")

	server_log_recorder.Info("Starting Dropbox base controller for %s cycle - Method: %s, URL: %s", 
		webCycleType, flow.Request.Method, flow.Request.URL.String())

	server_log_recorder.Debug("Request details - Host: %s, User-Agent: %s", 
		flow.Request.URL.Host,
		flow.Request.Header.Get("User-Agent"))

	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().DropboxAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	
	server_log_recorder.Debug("Extracted token value - Length: %d, Key: %s", 
		len(tokenValue), envConfig.RetrieveStaticEnvConfig().DropboxAccessTokenKey)

	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	sessionKey := flow.Request.Header.Get("mo-x-session-key")

	server_log_recorder.Debug("Session key extracted - Length: %d", len(sessionKey))

	var uuid string
	var updateUuid bool

	if jwtToken != nil {
		jwtToken.SessionKey = sessionKey
		uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
		
		server_log_recorder.Debug("JWT token valid - Email: %s, UUID: %s, UpdateUUID: %v", 
			jwtToken.Email, uuid, updateUuid)
	} else {
		uuid, updateUuid = "", false
		server_log_recorder.Debug("No JWT token found, UUID processing skipped")
	}

	if uuid != "" {
		server_log_recorder.SetRequestID(uuid)
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
		server_log_recorder.Debug("Updated request headers with new UUID: %s", uuid)
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(flow.Request.Header.Get("MORCUID"))
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
		server_log_recorder.Debug("Updated request headers with new RCUID: %s", rcuid)
	}

	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)
		
		server_log_recorder.ErrorWithErr(err, "Invalid JWT Access token found in the request - Token length: %d", len(tokenValue))
		
		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().DropboxAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		server_log_recorder.Info("Unauthorized access attempt - Sending 401 response, Request ID: %s", uuid)

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
	} else {
		server_log_recorder.Info("JWT token validated successfully - Processing %s cycle for user: %s", 
			webCycleType, jwtToken.Email)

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
					server_log_recorder.Debug("Added UUID cookie to response - Value length: %d", len(uuidCookieValue))
				}
			}
		default:
			{
				server_log_recorder.Warn("Unknown web cycle type: %s", webCycleType)
			}
		}
	}

	server_log_recorder.Info("Completed Dropbox base controller processing for %s cycle", webCycleType)
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	server_log_recorder.SetRequestID(uuid)

	server_log_recorder.Info("Starting Dropbox request handler - User: %s, Request ID: %s", 
		jwtToken.Email, uuid)

	appNameForFlow := envConfig.RetrieveStaticEnvConfig().DropboxAppKey
	
	server_log_recorder.Debug("Dropbox Request flow initiated - App: %s, Cycle: request", appNameForFlow)

	if loginCondition(flow) {
		server_log_recorder.Info("Login condition met - Initiating SAML request modification")
		
		server_log_recorder.Debug("Dropbox SAML Request Modifier flow initiated - App: %s, Cycle: request", appNameForFlow)
		SamlRequestModifier(flow, uuid, rcuid)
	} else {
		server_log_recorder.Debug("Login condition not met - Skipping SAML request modification")
	}

	server_log_recorder.Debug("Dropbox CASB Request flow initiated - App: %s, Cycle: request", appNameForFlow)
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)

	server_log_recorder.Info("Completed Dropbox request handler processing")
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	server_log_recorder.SetRequestID(uuid)

	server_log_recorder.Info("Starting Dropbox response handler - User: %s, Request ID: %s", 
		jwtToken.Email, uuid)

	appNameForflow := envConfig.RetrieveStaticEnvConfig().DropboxAppKey
	
	server_log_recorder.Debug("Dropbox CASB Response flow initiated - App: %s, Cycle: response", appNameForflow)
	
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)

	server_log_recorder.Info("Completed Dropbox response handler processing")
}
