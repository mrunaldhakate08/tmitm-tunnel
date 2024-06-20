package google

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"net/http"
	"regexp"
	"strings"
)

func BaseControllerGoogle(flow *proxy.Flow, webCycleType string) {

	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().GoogleAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().GoogleAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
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

func isLoginCondition(input string) bool {
	regexPattern := `^\/samlrp\/[^\/]+\/acs$`
	match, _ := regexp.MatchString(regexPattern, input)
	return match
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	if (flow.Request.URL.Host == "accounts.google.com" && flow.Request.Method == http.MethodPost && strings.Contains(flow.Request.URL.String(), "/samlrp") && strings.Contains(flow.Request.URL.String(), "/acs") && isLoginCondition(flow.Request.URL.Path)) || (flow.Request.URL.Host == "www.google.com" && flow.Request.Method == http.MethodPost && strings.Contains(flow.Request.URL.Path, "/acs") && strings.Contains(flow.Request.URL.Path, "/a/")) {
		SamlRequestModifier(flow)
	}
	HandleCASBRequest(flow, jwtToken)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	HandleCASBResponse(flow, jwtToken)
}
