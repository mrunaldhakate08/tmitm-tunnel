package office365

import (
	"bytes"
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	// "mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"regexp"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	appName := ""

	isOffice365TeamBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.microsoft\.com$`)
	isOffice365SharepointBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.sharepoint\.com$`)
	isOffice365OfficeLiveBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.officeapps\.live\.com$`)
	if isOffice365TeamBaseDomain.MatchString(flow.Request.URL.Host) || isOffice365SharepointBaseDomain.MatchString(flow.Request.URL.Host) || isOffice365OfficeLiveBaseDomain.MatchString(flow.Request.URL.Host) {
		appName = pathApplications(flow.Request.URL.Host)
	}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", "office365")
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}
	// if access {
	// 	cookieManager.UpdateCASBRequestCookies(flow)
	// }
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	appName := ""

	isOffice365TeamBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.microsoft\.com$`)
	isOffice365SharepointBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.sharepoint\.com$`)
	isOffice365OfficeLiveBaseDomain := regexp.MustCompile(`^[a-zA-Z0-9-]+\.officeapps\.live\.com$`)
	if isOffice365TeamBaseDomain.MatchString(flow.Request.URL.Host) || isOffice365SharepointBaseDomain.MatchString(flow.Request.URL.Host) || isOffice365OfficeLiveBaseDomain.MatchString(flow.Request.URL.Host) {
		appName = pathApplications(flow.Request.URL.Host)
	}

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", "office365")
	fmt.Println("access ::::::::::HandleCASB Response", access)
	if !access {
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile)
	}

	fmt.Println("RestrictionTemplate(Resp):  ", RestrictionTemplate)

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)

		bodySubstitution(flow, headerInfo, RestrictionTemplate.BodyInjection)
	}

	// if access {
	// 	cookieManager.UpdateyCASBResponseCookies(flow)
	// }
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
		fmt.Println("updatedValue: ", updatedValue)
	}
	fmt.Println("#########---->", flow.Request.Header.Get("Cookie"))
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte) {
	contentType := headerInfo.ContentType
	if strings.Contains(contentType, "text") || strings.Contains(contentType, "html") || strings.Contains(contentType, "javascript") {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo)
		if err != nil {
			fmt.Println("Error occurred reading body.")
			return
		}
		if len(bodyBytes) > 0 {
			for replacement := range replacementBodyByteArr {
				bodyBytes = bytes.ReplaceAll(bodyBytes, []byte("</html>"), replacementBodyByteArr[replacement])
			}
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo)
		}
	}
}
