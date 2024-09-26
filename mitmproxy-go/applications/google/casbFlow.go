package google

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	hostSelector := GoogleApplicationSelector{}
	appName := hostSelector.SelectApplication(flow.Request.URL.Host)
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().GoogleAppKey)
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}

	cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXorKey)
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	hostSelector := GoogleApplicationSelector{}
	appName := hostSelector.SelectApplication(flow.Request.URL.Host)

	nonce := utility.GetApplicationNonce(flow, "google")
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().GoogleAppKey)
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck)
			utility.UpdateContentLength(flow, headerInfo.ContentLength)
		}
	}

	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().GoogleAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXorKey, jwtToken.Expiry)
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
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool) {
	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo)
		if err != nil {
			fmt.Println("Error occurred reading body.")
			return
		}
		if len(bodyBytes) > 0 {
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo)
		}
	}
}
