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
	"mitmproxy-go/utility"
	"net/http"
	"net/url"
	"strings"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/slack"
	packageName = "slack"
	casbAppName = "slack"
)

func BaseControllerSlack(flow *proxy.Flow, webCycleType string) {
	logger.Info("Starting Slack base controller for %s cycle", webCycleType)
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s, RequestHeader: %v, Body: %s",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host,
		flow.Request.Header,
		flow.Request.Body)

	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().SlackAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)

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
		jwtToken = nil
		logger.Error("Invalid JWT Access token found in the request - Token: %s, Error: %v", tokenValue, err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().SlackAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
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
			}
		}
	}
	logger.Info("Completed Slack base controller processing for %s cycle", webCycleType)
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting Slack request handler")
	logger.Debug("Request handler details - JWTToken: %v, RequestHeader: %v", jwtToken, flow.Request.Header)

	logger.Info("Checking if the request is to Slack's checkcookie endpoint")
	logger.Debug("Request URL - Host: %s, Path: %s", flow.Request.URL.Host, flow.Request.URL.Path)
	if flow.Request.URL.Host == "slack.com" && flow.Request.URL.Path == "/checkcookie" {
		logger.Info("checkcookie endpoint found in the request")
		redirectParam := flow.Request.URL.Query().Get("redir")
		if redirectParam != "" {
			logger.Info("Redirect parameter found in the request - RedirectParam: %s", redirectParam)
			decodedURL, err := url.QueryUnescape(redirectParam)
			if err != nil {
				logger.Error("Error occurred while decoding the redirect parameter - RedirectParam: %s, Error: %v", redirectParam, err)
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
			logger.Info("Redirect response created and assigned to flow for Slack - RedirectURL: %s, Response: %v", redirectURL, flow.Response)
			return
		}
	}
	if strings.HasPrefix(flow.Request.URL.Path, "/sso/saml") {
		logger.Info("Login condtion met initiating SAML request modifier for Slack")
		SamlRequestModifier(flow, uuid, rcuid)
	}

	logger.Info("Slack CASB Request flow initiated")
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Slack response handler flow initiated")

	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
	logger.Info("Completed Slack response handler processing")
}
