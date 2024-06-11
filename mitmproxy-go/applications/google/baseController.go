package google

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"net/http"
	"strings"
)

func BaseControllerGOOGLE(flow *proxy.Flow, webCycleType string) {

	//tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().GoogleAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	//fmt.Println("tokenValue GOOGLE: ", tokenValue)

	tokenValue := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJvcmdhbml6YXRpb24iOiJtaW5pb3JhbmdlLm5ldCIsImVtYWlsIjoiYWpheUBtaW5pb3JhbmdlLm5ldCIsImFwcC1pZCI6IjY2MGNlMDQxNGExYjQyMzAyNDY1YjhlNiIsImFwcGxpY2F0aW9uLXR5cGUiOnsibmFtZSI6Imdvb2dsZSJ9LCJjYXNiLWFwcGxpY2F0aW9uIjoiZ29vZ2xlIiwiZ3JvdXAtaWQiOiI2NjBjZTA5MTRhMWI0MjMwMjQ2NWI4ZjUiLCJhdXRoLWtleSI6ImU4MTY0MTk5MDI3MzVhY2Q4MzMxYzQyZjM0NjEyY2VmMWU4OWQ5NGUiLCJyZXN0cmljdGlvbi1wb2xpY2llcyI6W3sidHlwZSI6Ik5PX1JFU1RSSUNUSU9OX1RZUEUiLCJjb25maWciOltdLCJhY2Nlc3MtY29udHJvbCI6ImFsbG93In1dLCJhcHAtY29uZmlnIjp7ImFwcC1yZXN0cmljdGlvbiI6W10sImFwcC1ibG9ja2VkIjpbXSwiYXBwLWFsbG93ZWQiOlsicHVibGljIiwiY2FsZW5kYXIiLCJjdXJyZW50cyIsImFkcyIsImdyb3VwcyIsInBob3RvcyIsIm5ld3MiLCJkb2NzIiwiZHJpdmUiLCJjbG91ZCIsImNvbnNvbGUiLCJrZWVwIiwibWFwcyIsIm1lZXQiLCJzaXRlcyIsInRhc2tzIiwieW91dHViZSIsIm1haWwiXSwiYXBwLWN1c3RvbS1yZXN0cmljdGlvbiI6e319LCJpYXQiOjE3MTIyMjE3MzN9.t0UsJ5WXnkxtcBbElL_l8aP3_gva_BGo8jRDXY-Wx5Y"

	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid access token!",
			"{ErrorBody-2}":  "(You are using an invalid access token to access the application. Please re-login and if the issue still persists contact your system admin.)",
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
	if flow.Request.URL.Host == "accounts.google.com" && flow.Request.Method == http.MethodPost && strings.Contains(flow.Request.URL.String(), "/acs") && flow.Request.URL.String() == isLoginAcsReq(string(flow.Request.Body)) {
		SamlRequestModifier(flow)
	}
	HandleCASBRequest(flow, jwtToken)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	HandleCASBResponse(flow, jwtToken)
}
