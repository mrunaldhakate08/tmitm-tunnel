package middleware

import (
	"fmt"
	"mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	"mitmproxy-go/applications/cookieManager/cookieManagerUtils"
	"mitmproxy-go/envConfig"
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
		var encryptionMechanism string
		casbApp := applicationDomainSelectorUtility.GetApplicationType(req.Host)
		switch casbApp {
		case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
			encryptionMechanism = envConfig.RetrieveStaticEnvConfig().EncryptionMechanismDynamicRotEncrypt
			break
		default:
			encryptionMechanism = envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor
		}
		fmt.Println(encryptionMechanism)
		UpdateCASBWebsocketRequestCookies(req, encryptionMechanism)
		return false
	}
}
