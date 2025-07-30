package services

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/utility"
)

/*
	acsDomain and acsPathPrefix is used for the endpoint where the SAML will be received and we can extract token first time from there.
*/

func GetTokenValue(flow *proxy.Flow, cookieName string, authTokenHeaderName string) string {
	var tokenValue string
	cookieMap := utility.ParseCookieString(flow.Request.Header.Get("Cookie"))

	if tokenString, exists := cookieMap[cookieName]; exists {
		tokenValue = tokenString
	} else if flow.Request.Header.Get(authTokenHeaderName) != "default" && flow.Request.Header.Get(authTokenHeaderName) != "" {
		tokenValue = flow.Request.Header.Get(authTokenHeaderName)
	} else {
		tokenValue = ""
	}

	if flow.Request.Header.Get(envConfig.RetrieveAuthConfig().AuthTokenHeaderName) == "default" || flow.Request.Header.Get(authTokenHeaderName) == "" {
		flow.Request.Header.Set(envConfig.RetrieveAuthConfig().AuthTokenHeaderName, tokenValue)
	}

	return tokenValue
}
