package cookieManager

import (
	"agent-mitmproxy-go/applications/cookieManager/cookieManagerUtils"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
)

func UpdateResponseCookieArrCASB(setCookieArr []string, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string, browserID string) ([]string, bool) {
	for i := 0; i < len(setCookieArr); i++ {
		setCookieArr[i] = cookieManagerUtils.EncryptResponseCookieCASB(setCookieArr[i], casbApp, encryptionMechanism, expiryValue, uuid, rcuid, browserID)
	}
	return setCookieArr, true
}

func UpdateCASBRequestCookies(flow *proxy.Flow, encryptionMechanism string, uuid string, rcuid string) {
	// Access Restriction Flow Needed to be added in it
	if len(flow.Request.Header["Cookie"]) > 0 {
		CookiesMap := cookieManagerUtils.ConvertRequestCookieStringToMapCASB(flow.Request.Header.Get("Cookie"))
		finalCookieValue := cookieManagerUtils.DecryptRequestCookiesStringCASB(CookiesMap, encryptionMechanism, flow.Request.Header.Get("mo-x-session-key"))
		flow.Request.Header.Del("Cookie")
		flow.Request.Header.Add("Cookie", finalCookieValue)
	}
}

func UpdateCASBResponseCookies(flow *proxy.Flow, casbApp, encryptionMechanism string, expiryValue int64, uuid string, rcuid string) {
	updatedCookie, updateCookieCheck := UpdateResponseCookieArrCASB(flow.Response.Header["Set-Cookie"], casbApp, encryptionMechanism, expiryValue, uuid, rcuid, flow.Request.Header.Get("mo-x-session-key"))
	if updateCookieCheck {
		flow.Response.Header.Del("Set-Cookie")
		for j := 0; j < len(updatedCookie); j++ {
			flow.Response.Header.Add("Set-Cookie", updatedCookie[j])
		}
	}
}

func RemoveAccessTokenFromRequest(flow *proxy.Flow) {
	pattern := `MOPROXYTOKEN[^;]*;`

	re := regexp.MustCompile(pattern)
	result := re.ReplaceAllString(flow.Request.Header.Get("Cookie"), "")

	flow.Request.Header.Del("Cookie")
	flow.Request.Header.Set("Cookie", result)
}
