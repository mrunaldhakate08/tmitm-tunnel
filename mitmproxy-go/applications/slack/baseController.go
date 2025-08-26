package slack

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

func BaseControllerSlack(flow *proxy.Flow, webCycleType string) {
	logger.Info("Starting Slack base controller for %s cycle, IP: %s, URL: %s", webCycleType, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host)

	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().SlackAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)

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
		jwtToken = nil
		logger.Error("Invalid JWT Access token found in the request - Token: %s, Error: %v", tokenValue, err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().SlackAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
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
			}
		}
	}
	logger.Info("Completed Slack base controller processing for %s cycle, IP: %s, URL: %s", webCycleType, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting Slack request handler, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request handler details - JWTToken: %v, Host: %s, Path: %s", jwtToken, flow.Request.URL.Host, flow.Request.URL.Path)

	if flow.Request.URL.Host == "slack.com" && flow.Request.URL.Path == "/checkcookie" {
		logger.Info("checkcookie endpoint found in the request")
		redirectParam := flow.Request.URL.Query().Get("redir")
		if redirectParam != "" {
			logger.Debug("Redirect parameter found in the request - RedirectParam: %s", redirectParam)
			decodedURL, err := url.QueryUnescape(redirectParam)
			if err != nil {
				logger.Error("Error occurred while decoding the redirect parameter: %s", redirectParam)
				return
			}

			// Parse the decoded URL to extract the host
			redirURL, err := url.Parse(decodedURL)
			if err != nil || redirURL.Host == "" {
				logger.Error("Error occurred while parsing the decoded URL - DecodedURL: %s, Error: %v", decodedURL, err)
				return
			}

			// Build the redirect URL dynamically based on the extracted host
			redirectURL := "https://" + redirURL.Host

			logger.Debug("Redirect URL: %s", redirectURL)

			// Create a 301 redirect response
			response := proxy.Response{
				StatusCode: 301, // Permanent Redirect
				Header: http.Header{
					"Location": []string{redirectURL},
				},
			}

			// Assign the response to the flow
			flow.Response = &response
			logger.Info("Redirect response created and assigned to flow for Slack - RedirectURL: %s", redirectURL)
			return
		}
	}
	if strings.HasPrefix(flow.Request.URL.Path, "/sso/saml") {
		logger.Info("Login condtion met initiating SAML request modifier for Slack")
		SamlRequestModifier(flow, uuid, rcuid)
	}

	logger.Info("Slack CASB Request flow initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Slack response handler flow initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
	logger.Info("Completed Slack response handler processing, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
