package slack

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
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
	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().SlackAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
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
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().SlackAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
	} else {
		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken)
			}
		case "response":
			{
				responseHandler(flow, jwtToken)
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {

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
		SamlRequestModifier(flow)
	}
	HandleCASBRequest(flow, jwtToken)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	HandleCASBResponse(flow, jwtToken)
}
