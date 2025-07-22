package slack

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/loggerUtility"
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
	funcName := "BaseControllerSlack(flow *proxy.Flow, webCycleType string)"
	token := services.AuthToken{Flow: flow}
	tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().SlackAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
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
		go server_log_recorder.WriteErrorLog(casbAppName, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, envConfig.RetrieveStaticEnvConfig().InvalidTokenUuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"jwtToken": jwtToken,
		}, err.Error(), "Invalid JWT Access token found in the request.")

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().SlackAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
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
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().SlackAppKey
	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Request") {
		go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "request",
		}, "Slack Request flow initiated.")
	}

	// Check if the request is to Slack's checkcookie endpoint
	if flow.Request.URL.Host == "slack.com" && flow.Request.URL.Path == "/checkcookie" {
		redirectParam := flow.Request.URL.Query().Get("redir")
		if redirectParam != "" {
			decodedURL, err := url.QueryUnescape(redirectParam)
			if err != nil {
				return
			}

			// Parse the decoded URL to extract the host
			redirURL, err := url.Parse(decodedURL)
			if err != nil || redirURL.Host == "" {
				return
			}

			// Build the redirect URL dynamically based on the extracted host
			redirectURL := "https://" + redirURL.Host

			// Create a 301 redirect response
			response := proxy.Response{
				StatusCode: 301, // Permanent Redirect
				Header: http.Header{
					"Location": []string{redirectURL},
				},
			}

			// Assign the response to the flow
			flow.Response = &response
			return
		}
	}
	if strings.HasPrefix(flow.Request.URL.Path, "/sso/saml") {
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
			go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
				"cycle": "request",
			}, "Slack SAML Request Modifier flow initiated.")
		}
		SamlRequestModifier(flow, uuid, rcuid)
	}
	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") {
		go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "request",
		}, "Slack CASB Request flow initiated.")
	}
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().SlackAppKey
	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Casb") {
		go server_log_recorder.WriteDebugLogForFlow(casbAppName, uuid, rcuid, filePath+"/baseController.go", packageName, funcName, map[string]interface{}{
			"cycle": "response",
		}, "Slack CASB Response flow initiated.")
	}
	HandleCASBResponse(flow, jwtToken, uuid, rcuid)
}
