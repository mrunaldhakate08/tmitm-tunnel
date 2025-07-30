package dropbox

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/applications/cookieManager"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/loggerUtility"
	"mitmproxy-go/loggerComponents/server_log_recorder"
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
	// Set request ID for logging
	server_log_recorder.SetRequestID(uuid)
	
	funcName := "func HandleCASBRequest(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	hostSelector := DropboxApplicationSelector{}
	appName := hostSelector.SelectApplication(flow)
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().DropboxAppKey

	server_log_recorder.Info("Starting CASB request handling for Dropbox application: %s", appName)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "request", envConfig.RetrieveStaticEnvConfig().DropboxAppKey, uuid, rcuid)

	if !access {
		server_log_recorder.Warn("Access restricted for Dropbox application: %s", appName)
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Restriction") {
			server_log_recorder.Debug("Access restriction details - JWT Token: %+v, App Name: %s", jwtToken, appName)
		}
		if strings.Contains(flow.Request.Header.Get("Accept"), "application/json") {
			bodyContent := string(`{"error": "you are not allowed to perform this operation. Contact your system administrator","message": "Operation blocked by miniOrange CASB"}`)
			response := proxy.Response{
				StatusCode: 403,
				Header:     http.Header{},
				Body:       []byte(bodyContent),
			}
			flow.Response = &response
			flow.Response.Header.Set("Content-Type", "application/json; charset=UTF-8")
			server_log_recorder.Info("Returning JSON error response for restricted access")
			return
		}
		server_log_recorder.Info("Applying custom response handler for restricted access")
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}
	if access {
		server_log_recorder.Debug("Processing CASB request cookies for Dropbox")
		cookieManager.UpdateCASBRequestCookies(flow, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, uuid, rcuid)
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Cookie") {
			server_log_recorder.Debug("CASB Request Cookie handling flow completed for Dropbox")
		}
		server_log_recorder.Info("CASB request handling completed successfully for Dropbox")
	}
}

func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	// Set request ID for logging
	server_log_recorder.SetRequestID(uuid)
	
	funcName := "func HandleCASBResponse(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"
	hostSelector := DropboxApplicationSelector{}
	appName := hostSelector.SelectApplication(flow)
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().DropboxAppKey

	server_log_recorder.Info("Starting CASB response handling for Dropbox application: %s", appName)

	nonce := utility.GetApplicationNonce(flow, "dropbox", uuid, rcuid)
	flow.Response.CustomParameters = map[string]interface{}{"nonce": nonce}
	server_log_recorder.Debug("Generated nonce for Dropbox response: %s", nonce)

	access, RestrictionTemplate := restrictionHandler.RestrictionServiceCASB(flow, jwtToken, appName, "response", envConfig.RetrieveStaticEnvConfig().DropboxAppKey, uuid, rcuid)

	if !access {
		server_log_recorder.Warn("Access restricted for Dropbox response - Host: %s", flow.Request.URL.Host)
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Restriction") {
			server_log_recorder.Debug("Response access restriction details - Host: %s, Cycle: response", flow.Request.URL.Host)
		}
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, RestrictionTemplate.RestrictionContext, RestrictionTemplate.RestrictionTemplateFile, uuid, rcuid)
	}

	if RestrictionTemplate != nil && RestrictionTemplate.IsBodyInjection {
		headerInfo := serviceModels.NewHeaderInfo(flow)
		server_log_recorder.Info("Initiating response body injection for Dropbox - Host: %s", flow.Request.URL.Host)
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Response") {
			server_log_recorder.Debug("Response body substitution flow initiated - Host: %s, Cycle: response", flow.Request.URL.Host)
		}
		clipboardScriptBody, exists := RestrictionTemplate.BodyInjection["CLIPBOARD_RESTRICT"]
		if exists {
			contentTypeCheck := strings.Contains(headerInfo.ContentType, "text/html")
			server_log_recorder.Debug("Applying clipboard restriction script - Content-Type: %s", headerInfo.ContentType)
			bodySubstitution(flow, headerInfo, []byte("<body"), clipboardScriptBody, contentTypeCheck, uuid, rcuid)
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
		}
	}

	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Cookie") {
		server_log_recorder.Debug("Response cookie update flow initiated - Host: %s, Cycle: response", flow.Request.URL.Host)
	}
	server_log_recorder.Debug("Processing CASB response cookies for Dropbox")
	cookieManager.UpdateCASBResponseCookies(flow, envConfig.RetrieveStaticEnvConfig().DropboxAppKey, envConfig.RetrieveStaticEnvConfig().EncryptionMechanismXor, jwtToken.Expiry, uuid, rcuid)
	server_log_recorder.Info("CASB response handling completed successfully for Dropbox")
}

func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string) {
	// Set request ID for logging
	server_log_recorder.SetRequestID(uuid)
	
	funcName := "func SamlRequestModifier(flow *proxy.Flow, uuid string, rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().DropboxAppKey
	
	server_log_recorder.Info("Starting SAML request modification for Dropbox")
	if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
		server_log_recorder.Debug("Initiating SAML decryption process - Request body length: %d", len(flow.Request.Body))
	}

	samlResponse, exists := utility.GetQueryParam(string(flow.Request.Body), "SAMLResponse", uuid, rcuid)
	if exists {
		server_log_recorder.Debug("Found SAML response in request body, processing...")
		samlResponseParts, err := cipher_suite.SplitSamlXmlIntoParts(samlResponse, len(samlResponse)/10, uuid, rcuid)
		if err != nil {
			server_log_recorder.ErrorWithErr(err, "Error occurred in partitioning SAML response")
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
				server_log_recorder.Debug("SAML partitioning error details - SAML Response length: %d", len(samlResponse))
			}
		}
		samlResponseRotated, err := cipher_suite.ShiftSamlResponsePartsBackward(samlResponseParts, 4, uuid, rcuid)
		if err != nil {
			server_log_recorder.ErrorWithErr(err, "Error occurred in rotating SAML response parts")
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
				server_log_recorder.Debug("SAML rotation error details - Parts count: %d, Shift amount: 4", len(samlResponseParts))
			}
		}
		if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
			server_log_recorder.Debug("SAML Response rotated successfully - Original length: %d, Rotated length: %d", len(samlResponse), len(strings.Join(samlResponseRotated, "")))
		}
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "SAMLResponse", strings.Join(samlResponseRotated, ""), uuid, rcuid)
		if update {
			server_log_recorder.Info("SAML Response updated successfully in request body")
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Saml") {
				server_log_recorder.Debug("SAML Response update details - Original: %d chars, Updated: %d chars", len(samlResponse), len(strings.Join(samlResponseRotated, "")))
			}
			flow.Request.Body = []byte(updatedValue)
		} else {
			server_log_recorder.Error("Failed to update SAML response in request body")
		}
	} else {
		server_log_recorder.Debug("No SAML response found in request body")
	}
	server_log_recorder.Info("SAML request modification completed for Dropbox")
}

func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, findBytes []byte, replacementBodyByteArr [][]byte, contentTypeCheck bool, uuid string, rcuid string) {
	// Set request ID for logging
	server_log_recorder.SetRequestID(uuid)
	
	funcName := "func bodySubstitution(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte,uuid string,rcuid string)"
	appNameForFlow := envConfig.RetrieveStaticEnvConfig().DropboxAppKey
	
	server_log_recorder.Debug("Starting body substitution for Dropbox - Content-Type: %s", headerInfo.ContentType)
	
	if contentTypeCheck {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
		if err != nil {
			server_log_recorder.ErrorWithErr(err, "Error occurred reading response body for substitution")
			return
		}
		if len(bodyBytes) > 0 {
			server_log_recorder.Debug("Processing body substitution - Body size: %d bytes", len(bodyBytes))
			bodyBytes = scriptsinjection.ScriptInjections(flow, findBytes, bodyBytes, replacementBodyByteArr, uuid, rcuid)
			if envConfig.RetrieveLoggingConfig().EnableDebugLog && loggerUtility.IsLoggingEnabledForAppAndFlow(appNameForFlow, "Response") {
				server_log_recorder.Debug("Body substitution completed successfully for Dropbox")
			}
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			server_log_recorder.Info("Body substitution and re-encoding completed for Dropbox")
		} else {
			server_log_recorder.Debug("Empty response body, skipping substitution")
		}
	} else {
		server_log_recorder.Debug("Content type check failed, skipping body substitution - Content-Type: %s", headerInfo.ContentType)
	}
}
