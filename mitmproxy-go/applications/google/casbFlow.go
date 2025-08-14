package google

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestIDAndUUID(rcuid, uuid)
	hostSelector := GoogleApplicationSelector{}
	appName := hostSelector.SelectApplication(flow)

	logger.Info("Starting CASB request handling for Google application: %s", appName)
	logger.Debug("CASB request details - User: %s, App: %s, URL: %s, Method: %s",
		jwtToken.Email, appName, flow.Request.URL.String(), flow.Request.Method)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().GoogleAppKey, uuid, rcuid)

	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)

	if !access {
		logger.Info("Access restricted for Google application: %s", appName)
		logger.Debug("Request headers for restricted access to Google: %+v", flow.Request.Header)

		if strings.Contains(flow.Request.Header.Get("Accept"), "application/json") {
			bodyContent := string(`{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`)
			response := proxy.Response{
				StatusCode: 403,
				Header:     http.Header{},
				Body:       []byte(bodyContent),
			}
			flow.Response = &response
			flow.Response.Header.Set("Content-Type", "application/json; charset=UTF-8")
			logger.Info("Returning JSON error response for restricted access to Google")
			return
		}
		logger.Info("Applying custom response handler for restricted access for Google")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		logger.Info("Processing CASB request cookies for Google")
		logger.Debug("Request headers before cookie processing - Headers: %+v", flow.Request.Header)

		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)

		logger.Debug("Request headers after cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("CASB request handling completed successfully for Google")
	}

}
func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestIDAndUUID(rcuid, uuid)
	hostSelector := GoogleApplicationSelector{}
	appName := hostSelector.SelectApplication(flow)

	logger.Info("Starting CASB response handling for Google application: %s", appName)
	logger.Debug("CASB response details - JWTToken: %v, AppName: %s, StatusCode: %d, ContentType: %s",
		jwtToken, appName, flow.Response.StatusCode, flow.Response.Header.Get("Content-Type"))

	nonce := utility.GetApplicationNonce(flow, "google", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}
	logger.Debug("Generated nonce for Google response - Nonce: %s", nonce)

	logger.Info("Evaluating CASB response restriction for Google")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().GoogleAppKey, uuid, rcuid)
	logger.Debug("CASB response restriction check result - Access: %v, HasRestrictionTemplate: %v", access, RestrictionTemplate != nil)

	if !access {
		logger.Info("Access restricted for Google application: %s", appName)
		logger.Debug("Response headers for access restriction details for Google: %+v", flow.Response.Header)

		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		logger.Info("Response body substitution flow initiated for Google")

		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for Google")
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, HeaderInfo: %v", contentTypeCheck, headerInfo)

			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)

			logger.Info("Body substitution completed successfully for Google")
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)

			logger.Info("Content length updated successfully for Google")
			logger.Debug("Response headers after body substitution and content length update - Headers: %+v", flow.Response.Header)
		}
	}

	logger.Info("Response cookie update flow initiated for Google")
	logger.Debug("Response headers before cookie update - Headers: %+v", flow.Response.Header)

	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().GoogleAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)

	logger.Debug("Response headers after cookie update - Headers: %+v", flow.Response.Header)
	logger.Info("CASB response handling completed successfully for Google")

}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	logger.SetRequestIDAndUUID(rcuid, uuid)
	logger.Info("Starting SAML request modification for Google and checking if SAMLResponse exists in the request body")

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		logger.Info("Found SAML response in request body")
		logger.Debug("Splitting SAML response into parts - SAMLResponse: %s, Parts: %d", samlResponse, len(samlResponse)/10)

		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in partitioning SAML response , SAML Response: %s, Error: %v", samlResponse, err)
		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in rotating SAML response parts - SAML Response Parts: %s, Error: %v", samlResponseParts, err)
		}

		logger.Info("SAML response rotated successfully")
		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			logger.Info("SAML Response updated successfully in request body")
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)
			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Failed to update SAML response in request body")
		}
	}
	logger.Info("SAML request modification completed for Google")
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	logger.SetRequestIDAndUUID(rcuid, uuid)
	logger.Info("Starting body substitution for Google")
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes Contains: %t, ReplacementBodyByteArr Contains: %t, ContentTypeCheck: %v", headerInfo, findBytes != nil, replacementBodyByteArr != nil, contentTypeCheck)

	if contentTypeCheck {
		logger.Info("Decoding response body for substitution")
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - Header Info: %+v, Error: %v", headerInfo, err)
			return
		}
		if len(bodyBytes) > 0 {
			logger.Info("Processing body substitution for Google")

			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			logger.Debug("Script injections applied successfully for Google - BodyBytes Contains: %t", string(bodyBytes) != "")
			logger.Info("Body substitution completed successfully for Google")

			logger.Debug("Re-encoding response body for Google - HeaderInfo: %v", headerInfo)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Info("Response body re-encoded successfully for Google")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
}
