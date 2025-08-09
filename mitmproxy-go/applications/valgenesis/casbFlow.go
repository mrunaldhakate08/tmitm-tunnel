package valgenesis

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
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB request handling for valgenesis application")
	logger.Debug("CASB request details - User: %s, URL: %s, Method: %s",
		jwtToken.Email, flow.Request.URL.String(), flow.Request.Method)

	appName := ""

	logger.Info("Checking CASB restriction for valgenesis")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey, uuid, rcuid)
	logger.Debug("CASB restriction check result - Access: %v, HasRestrictionTemplate: %v",
		access, RestrictionTemplate != nil)
	if !access {
		logger.Debug("Access is restricted for the valgenesis application: %s", appName)

		logger.Info("Checking if the request header contains Accept as application/json")
		if strings.Contains(flow.Request.Header.Get("Accept"), "application/json") {
			bodyContent := string(`{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`)
			response := proxy.Response{
				StatusCode: 403,
				Header:     http.Header{},
				Body:       []byte(bodyContent),
			}
			flow.Response = &response
			logger.Debug("Response for restricted access of valgenesis application: %v", flow.Response)
			logger.Info("Setting content type for valgenesis application restricted access")
			flow.Response.Header.Set("Content-Type", "application/json; charset=UTF-8")
			logger.Info("Updated response for restricted access of valgenesis application: %v", flow.Response.Header)
			return
		}
		logger.Info("Applying restricted access response handler for valgenesis")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		logger.Debug("Request headers before cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("Access granted for valgenesis application, updating CASB request cookies")
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
		logger.Debug("Request headers after cookie processing - Headers: %+v", flow.Request.Header)
		logger.Info("CASB request cookie handling flow completed for valgenesis")
	}
}
func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB response handling for valgenesis application")
	logger.Debug("CASB response details - JWTToken: %v, StatusCode: %d, ResponseHeader: %v",
		jwtToken, flow.Response.StatusCode, flow.Response.Header)

	appName := ""

	logger.Info("Getting application nonce for valgenesis")
	nonce := utility.GetApplicationNonce(flow, envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey, uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}
	logger.Debug("Generated nonce for valgenesis: %s", nonce)

	logger.Info("Checking CASB restriction for valgenesis")
	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey, uuid, rcuid)
	if !access {
		logger.Debug("Response headers for restricted access to valgenesis: %+v", flow.Response.Header)
		logger.Info("Applying restricted access response handler for valgenesgss")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		logger.Info("Response body substitution flow initiated for valgenesis")
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			logger.Info("Clipboard restriction script exists for valgenesis")
			logger.Debug("Clipboard restriction script: %+v", clipboardScriptBody)
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")

			logger.Debug("Applying clipboard restriction script - ContentTypeCheck: %v, ClipboardScriptBody: %s, HeaderInfo: %v", contentTypeCheck, clipboardScriptBody, headerInfo)
			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)
			logger.Info("Body substitution completed successfully for valgenesis")
			logger.Debug("Updating content length for valgenesis - OriginalLength: %d, NewLength: %d",
				headerInfo.ContentLength, len(flow.Response.Body))

			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Info("Content length updated successfully for valgenesis")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
	logger.Info("Response cookie update flow initiated for valgenesis")
	logger.Debug("Response headers before cookie update - Headers: %+v", flow.Response.Header)

	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
	logger.Info("Response cookie update flow completed for valgenesis")
	logger.Debug("Response headers after cookie update - Headers: %+v", flow.Response.Header)
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Debug("Request body before SAML modification - Body: %s", string(flow.Request.Body))

	logger.Info("Stared SAML request modifier flow and checking if SAML response exists in the request body for valgenesis")
	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		logger.Info("SAML response exists in the request body for valgenesis")
		logger.Debug("Splitting SAML response into parts - SAMLResponse: %s, Parts: %d", samlResponse, len(samlResponse)/10)
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in partitioning SAML - samlResponse: %s, Error: %v", samlResponse, err)
		}
		logger.Debug("Shifting SAML response parts backward - SAMLResponseParts: %s, Parts: %d", samlResponseParts, len(samlResponseParts))
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred in rotating SAML response parts - SAML Response Parts: %s, Error: %v", samlResponseParts, err)
		}
		logger.Info("SAML response parts rotated successfully")
		logger.Debug("SAML Response rotated successfully - OriginalLength: %d, RotatedLength: %d, Parts: %d",
			len(samlResponse),
			len(strings.Join(samlResponseRotated, "")),
			len(samlResponseRotated)/10,
		)

		logger.Debug("Updating query parameter - Rotated SAMLResponse: %s", strings.Join(samlResponseRotated, ""))
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			logger.Info("SAML response updated successfully")
			logger.Debug("Updated SAML response - UpdatedValue: %s", updatedValue)
			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Failed to update SAML response in request body - RequestBody: %s", string(flow.Request.Body))
		}
	}
	logger.Info("SAML request modification completed for valgenesis")
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting body substitution for valgenesis")
	logger.Debug("Body substitution details - HeaderInfo: %v, FindBytes: %s, ReplacementBodyByteArr: %+v, ContentTypeCheck: %v", headerInfo, findBytes, replacementBodyByteArr, contentTypeCheck)

	if contentTypeCheck {
		logger.Info("Decoding response body for substitution")
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			logger.Error("Error occurred while reading response body for substitution - ContentType: %+v, Error: %v", headerInfo.ContentType, err)
			return
		}
		if len(bodyBytes) > 0 {
			logger.Info("Processing body substitution for valgenesis")
			logger.Debug("Applying script injections for valgenesis - Find Bytes: %s, BodyBytes: %s, Replacement Body Byte Arr: %+v", findBytes, bodyBytes, replacementBodyByteArr)

			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			logger.Debug("Script injections applied successfully for valgenesis - BodyBytes: %s", string(bodyBytes))
			logger.Info("Body substitution completed successfully for valgenesis")

			logger.Debug("Re-encoding response body for valgenesis - BodyBytes: %s, HeaderInfo: %v", string(bodyBytes), headerInfo)
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Info("Response body re-encoded successfully for valgenesis")
			logger.Debug("Response headers after body substitution - Headers: %+v", flow.Response.Header)
		}
	}
}
