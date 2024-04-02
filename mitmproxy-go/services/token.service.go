package services

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"strings"
)

/*
	acsDomain and acsPathPrefix is used for the endpoint where the SAML will be received and we can extract token first time from there.
*/

func GetTokenValue(flow *proxy.Flow, cookieName string, authTokenHeaderName string, acsDomain string, acsPathPrefix string) string {
	var tokenValue string
	cookieMap := utility.ParseCookieString(flow.Request.Header.Get("Cookie"))

	if tokenString, exists := cookieMap[cookieName]; exists {
		tokenValue = tokenString
	} else if flow.Request.Header.Get(authTokenHeaderName) != "default" && flow.Request.Header.Get(authTokenHeaderName) != "" {
		tokenValue = flow.Request.Header.Get(authTokenHeaderName)
	} else if flow.Request.URL.Host == acsDomain && strings.HasPrefix(flow.Request.URL.Path, acsPathPrefix) {
		token, existsVal := utility.GetQueryParam(string(flow.Request.Body), authTokenHeaderName)
		if existsVal {
			tokenValue = token
		} else {
			tokenValue = ""
		}
	} else {
		tokenValue = ""
	}

	return tokenValue
}
