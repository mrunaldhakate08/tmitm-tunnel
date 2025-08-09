package office365

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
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
	logger.Info("Starting Office365 base controller for %s cycle", webCycleType)
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s, RequestHeader: %v, Body: %s",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host,
		flow.Request.Header,
		flow.Request.Body)

	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().Office365AccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)

	logger.Debug("Extracted token value - Token: %s, AccessTokenKey: %s", tokenValue, envConfig.RetrieveStaticEnvConfig().SlackAccessTokenKey)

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

	if uuid != "" {
		logger.SetRequestID(uuid)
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
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().Office365AppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		logger.Info("JWT validation failed due to invalid or expired JWT token - ErrorCode: 401")
		logger.Debug("Error context for unauthorized access - ErrorContext: %+v", errContextMap)

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate

		logger.Info("Applying unauthorized access restriction response handler")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
	} else {
		logger.Info("JWT token validated successfully - Processing %s cycle for user: %s", webCycleType, jwtToken.Email)
		logger.Debug("JWT token details - JWTToken: %v", jwtToken)

		switch webCycleType {
		case "request":
			{
				logger.Info("Request handler flow initiated")
				logger.Debug("Request handler details - JWTToken: %v", jwtToken)
				requestHandler(flow, jwtToken, uuid, rcuid)
			}
		case "response":
			{
				logger.Info("Response handler flow initiated")
				logger.Debug("Response handler details - JWTToken: %v", jwtToken)
				responseHandler(flow, jwtToken, uuid, rcuid)
				logger.Info("Setting UUID cookie in response header")
				uuidCookieValue := server_log_recorder.SetUuidValue(jwtToken.Email, flow.Request.URL.Host, flow.Request.Header.Get("MOUUID-Set-Value"), flow.Request.Header.Get("MOUUID"))
				if uuidCookieValue != "" {
					flow.Response.Header.Add("Set-Cookie", uuidCookieValue)
					logger.Debug("Added UUID cookie to response header - CookieValue: %s, ResponseHeaders: %+v",
						uuidCookieValue, flow.Response.Header.Get("Set-Cookie"))
				}
			}
		}
	}
	logger.Info("Completed Office365 base controller processing for %s cycle", webCycleType)
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting office365 request handler")
	logger.Debug("Request handler details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)

	refererDomain := ""
	logger.Info("Checking for referer in request header")
	referer := flow.Request.Header.Get("Referer")
	if referer != "" {
		logger.Info("Referer found in request header - Referer: %s", referer)
		refererURL, err := url.Parse(referer)
		if err == nil {
			refererDomain = refererURL.Hostname()
			logger.Debug("Referer domain extracted - RefererDomain: %s", refererDomain)
		}
	}

	logger.Info("Checking for OhpAuth cookie in request header")
	ohpAuthCookie := flow.Request.Header.Get("Cookie")
	logger.Debug("OhpAuth cookie found in request header - OhpAuthCookie: %s", ohpAuthCookie)

	// Log the referer and domain
	logger.Info("Checking if login condition is met for office365")
	if flow.Request.URL.Host == "www.office.com" && flow.Request.URL.Path == "/" && refererDomain == "login.microsoftonline.com" && !strings.Contains(ohpAuthCookie, "OhpAuth") {
		redirectURL := "https://www.office.com/login?ru=%2f"
		response := proxy.Response{
			StatusCode: 301, // OK status
			Header: http.Header{
				"Location": []string{redirectURL},
			},
		}
		flow.Response = &response
		logger.Debug("Response for office365 login condition met : %v", response)
		return
	}

	logger.Info("Checking if login condition is met for office365")
	if isLoginCondition(flow) {
		logger.Info("Login condition met - Initiating SAML request modification for office365")
		SamlRequestModifier(flow, uuid, rcuid)
	}

	logger.Info("Handling CASB request for office365")
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
	logger.Info("Completed office365 request handler processing")
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Office365 CASB response flow initiated")
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
	logger.Info("Completed office365 response handler processing")
}
