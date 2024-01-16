package shopify

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/utility"
	"strings"
)

func HandleShopifyCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	//UpdateShopifyCASBRequestCookies(flow)
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "")
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}
}

func UpdateShopifyCASBRequestCookies(flow *proxy.Flow) {
	// Access Restriction Flow Needed to be added in it
	if len(flow.Request.Header["Cookie"]) > 0 {
		CookiesMap := utility.ConvertRequestCookieStringToMapCASB(flow.Request.Header.Get("Cookie"))
		finalCookieValue := utility.JoinRequestCookiesStringCASB(CookiesMap)
		flow.Request.Header.Del("Cookie")
		flow.Request.Header.Add("Cookie", finalCookieValue)
	}
}

func HandleShopifyCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	//UpdateShopifyCASBResponseCookies(flow)
}

func UpdateShopifyCASBResponseCookies(flow *proxy.Flow) {
	if strings.Contains(flow.Request.URL.Host, ".shopify.com") {
		updatedCookie, updateCookieCheck := utility.UpdateResponseCookieArrCASB(flow.Response.Header["Set-Cookie"])
		if updateCookieCheck {
			flow.Response.Header.Del("Set-Cookie")
			for j := 0; j < len(updatedCookie); j++ {
				flow.Response.Header.Add("Set-Cookie", updatedCookie[j])
			}
		}
	}
}

func SamlRequestModifier(flow *proxy.Flow) {
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse")
	if exists {
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10)
		if err != nil {

		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4)
		if err != nil {

		}

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""))
		if update {
			flow.Request.Body = []byte(updatedValue)
		}
	}
	fmt.Println("#########---->", flow.Request.Header.Get("Cookie"))
}
