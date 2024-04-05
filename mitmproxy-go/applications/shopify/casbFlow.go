package shopify

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/utility"
	"strings"
)

func HandleShopifyCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, "", "request", "shopify")
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}
	cookieManager.UpdateCASBRequestCookies(flow)
}

func HandleShopifyCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().ShopifyAppKey)
}

func SamlRequestModifier(flow *proxy.Flow) {
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse")
	if exists {
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10)
		if err != nil {
			fmt.Println("Error occurred in partitioning SAML")
		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4)
		if err != nil {
			fmt.Println("Error occurred in rotating SAML")
		}
		fmt.Println("Updated SAML Response --> ", strings.Join(samlResponseRotated, ""))

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""))
		if update {
			flow.Request.Body = []byte(updatedValue)
		}

	}
	fmt.Println("#########---->")
}
