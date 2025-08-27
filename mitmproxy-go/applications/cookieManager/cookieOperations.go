package cookieManager

import (
	"mitmproxy-go/applications/cookieManager/cookieManagerUtils"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
)

func UpdateResponseCookieArrCASB(setCookieArr []string, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string, browserID string, logger *logger.Logger) ([]string, bool) {
	logger.Info("Starting CASB response cookie array update")
	for i := 0; i < len(setCookieArr); i++ {
		setCookieArr[i] = cookieManagerUtils.EncryptResponseCookieCASB(setCookieArr[i], casbApp, encryptionMechanism, expiryValue, uuid, rcuid, browserID, logger)
	}
	logger.Info("CASB response cookie array update completed")
	return setCookieArr, true
}

func UpdateCASBRequestCookies(flow *proxy.Flow, encryptionMechanism string, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting CASB request cookie update, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	// Access Restriction Flow Needed to be added in it
	if len(flow.Request.Header["Cookie"]) > 0 {
		logger.Debug("Cookies found in request header")
		CookiesMap := cookieManagerUtils.ConvertRequestCookieStringToMapCASB(flow.Request.Header.Get("Cookie"), logger)
		finalCookieValue := cookieManagerUtils.DecryptRequestCookiesStringCASB(CookiesMap, encryptionMechanism, flow.Request.Header.Get("mo-x-session-key"), logger)
		flow.Request.Header.Del("Cookie")
		flow.Request.Header.Add("Cookie", finalCookieValue)
	}
	logger.Info("CASB request cookie update completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func UpdateCASBResponseCookies(flow *proxy.Flow, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting CASB response cookie update, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	updatedCookie, updateCookieCheck := UpdateResponseCookieArrCASB(flow.Response.Header["Set-Cookie"], casbApp, encryptionMechanism, expiryValue, uuid, rcuid, flow.Request.Header.Get("mo-x-session-key"), logger)
	if updateCookieCheck {
		flow.Response.Header.Del("Set-Cookie")
		for j := 0; j < len(updatedCookie); j++ {
			flow.Response.Header.Add("Set-Cookie", updatedCookie[j])
		}
	}
	logger.Info("CASB response cookie update completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func RemoveAccessTokenFromRequest(flow *proxy.Flow) {
	logger := flow.Log
	logger.Info("Removing access token from request, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	pattern := `MOPROXYTOKEN[^;]*;`

	re := regexp.MustCompile(pattern)
	result := re.ReplaceAllString(flow.Request.Header.Get("Cookie"), "")

	flow.Request.Header.Del("Cookie")
	flow.Request.Header.Set("Cookie", result)
	logger.Info("Access token removed from request, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
