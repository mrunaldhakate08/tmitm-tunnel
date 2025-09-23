package middleware

import (
	"agent-mitmproxy-go/applications/cookieManager/cookieManagerUtils"
	"agent-mitmproxy-go/envConfig"
	"net/http"
)

func UpdateCASBWebsocketRequestCookies(request *http.Request, encryptionMechanism string) {
	// Access Restriction Flow Needed to be added in it
	if len(request.Header["Cookie"]) > 0 {
		CookiesMap := cookieManagerUtils.ConvertRequestCookieStringToMapCASB(request.Header.Get("Cookie"))
		finalCookieValue := cookieManagerUtils.DecryptRequestCookiesStringCASB(CookiesMap, encryptionMechanism, request.Header.Get("mo-x-session-key"))
		request.Header.Del("Cookie")
		request.Header.Add("Cookie", finalCookieValue)
	}
}

func WebSocketRequestMiddlewareHandler(req *http.Request) bool {
	if req.Header.Get("mo-access-auth") == "" {
		return true
	} else {
		encryptionMechanism := envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor
		UpdateCASBWebsocketRequestCookies(req, encryptionMechanism)
		return false
	}
}
