package shopify

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func getApplicationFlowConfigShopifyPlus(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) *shopifyPlusModel {
	return &shopifyPlusModel{
		cloudAccessSecurityBroker: jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb],
	}
}

func getApplicationFlowConfigShopifyNonPlus(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) *shopifyNonPlusModel {
	if jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeySso] == false {
		return nil
	} else {
		return &shopifyNonPlusModel{
			singleSignOn:              jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeySso],
			multiStaffLogin:           jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyMultiStaff],
			cloudAccessSecurityBroker: jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb],
		}
	}
}

func BaseControllerShopify(flow *proxy.Flow, webCycleType string) {
	logger.Info("Starting base controller for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s, RequestHeader: %v",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host,
		flow.Request.Header)

	/*
		[+] Conditions:
				Shopify Non-Plus:
					1) By default SSO is enabled for shopify non-plus
					2) If Multi Staff is enabled then multi-staff controllers will be triggered.
					3) If CASB is enabled then CASB controllers will be triggered.

				Shopify Plus
					1) SSO and MSA doesn't exist
					2) Only CASB exists

		[+] SSO doesn't require cookie encryption
		[+] CASB requires cookie encryption
	*/

	var tokenValue, sessionKey, uuid, morcuid string
	var updateUuid bool
	var err error
	var jwtToken *jwtOperations.ProxyToken

	if flow.Request.CustomParameters != nil {
		logger.Info("Custom parameters are present for shopify, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
		logger.Debug("Custom parameters for shopify: %v", flow.Request.CustomParameters)
		sessionKey = flow.Request.CustomParameters["sessionKey"].(string)
		tokenValue = flow.Request.CustomParameters["jwt-token"].(string)
		logger.Debug("SessionKey and TokenValue fetched from custom parameters for shopify - SessionKey: %s, TokenValue: %s", sessionKey, tokenValue)
		flow.Request.Header.Set("Macaddress", flow.Request.CustomParameters["Macaddress"].(string))
		flow.Request.Header.Set("Ostype", flow.Request.CustomParameters["Ostype"].(string))
		logger.Debug("Request Header after adding macaddress and ostype from custom parameters - Macaddress: %s, Ostype: %s", flow.Request.Header.Get("Macaddress"), flow.Request.Header.Get("Ostype"))

		jwtToken, err = jwtOperations.ParseJWTToken(tokenValue)
		if jwtToken != nil {
			jwtToken.SessionKey = sessionKey
			uuid, updateUuid = flow.Request.CustomParameters["uuid"].(string), flow.Request.CustomParameters["updateUuid"].(bool)
			logger.Debug("JWT token fetched successfully - JWTToken: %v, UUID: %s, UpdateUUID: %v", jwtToken, uuid, updateUuid)
		} else {
			uuid, updateUuid = "", false
			logger.Debug("No JWT token found, UUID processing skipped - TokenValue: %s", tokenValue)
		}

		morcuid = flow.Request.CustomParameters["morcuid"].(string)

	} else {
		logger.Info("No custom parameters found for shopify, fetching from request header, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		flow.Request.CustomParameters = make(map[string]interface{})
		sessionKey = flow.Request.Header.Get("mo-x-session-key")
		flow.Request.CustomParameters["sessionKey"] = sessionKey
		logger.Debug("SessionKey fetched from request header for shopify and added to custom parameters - SessionKey: " + sessionKey)

		token := services.AuthToken{Flow: flow}
		tokenValue := token.GetTokenValue(envConfig.RetrieveStaticEnvConfig().ShopifyAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
		logger.Debug("TokenValue fetched from request header for shopify - TokenValue: " + tokenValue)
		flow.Request.CustomParameters["jwt-token"] = tokenValue

		flow.Request.CustomParameters["Macaddress"] = flow.Request.Header.Get("Macaddress")
		flow.Request.CustomParameters["Ostype"] = flow.Request.Header.Get("Ostype")
		logger.Debug("Custom parameters for shopify - CustomParameters: %v", flow.Request.CustomParameters)

		jwtToken, err = jwtOperations.ParseJWTToken(tokenValue)

		if jwtToken != nil {
			jwtToken.SessionKey = sessionKey
			uuid, updateUuid = server_log_recorder.GetUuidValue(flow.Request.Header.Get("Cookie"), jwtToken.Email)
			logger.Debug("JWT token fetched successfully - JWTToken: %v, UUID: %s, UpdateUUID: %v", jwtToken, uuid, updateUuid)
		} else {
			uuid, updateUuid = "", false
			logger.Debug("No JWT token found, UUID processing skipped - TokenValue: %s", tokenValue)
		}
		flow.Request.CustomParameters["uuid"] = uuid
		flow.Request.CustomParameters["updateUuid"] = updateUuid

		morcuid = flow.Request.Header.Get("MORCUID")
		flow.Request.CustomParameters["morcuid"] = morcuid
		logger.Debug("morcuid fetched from request header for shopify and added to custom parameters - morcuid: %s", morcuid)
	}

	if updateUuid {
		flow.Request.Header.Set("MOUUID", uuid)
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
		logger.Debug("Updated request headers with new UUID - UUID: %s, HeadersUpdated: %v", uuid, map[string]string{
			"MOUUID":           flow.Request.Header.Get("MOUUID"),
			"MOUUID-Set-Value": flow.Request.Header.Get("MOUUID-Set-Value"),
		})
	}

	var rcuid string
	var updateRcuid bool

	rcuid, updateRcuid = server_log_recorder.GetRcuidValue(morcuid)
	logger := logger.NewLoggerForRequest(rcuid, uuid)
	flow.Log = logger
	if updateRcuid {
		flow.Request.Header.Set("MORCUID", rcuid)
		logger.Debug("Updated request headers with new RCUID - RCUID: %s, HeadersUpdated: %v", rcuid, map[string]string{
			"MORCUID": flow.Request.Header.Get("MORCUID"),
		})
	}
	if err != nil {
		logger.Error("Invalid JWT Access token found in the request - Token: %s, Error: %v", tokenValue, err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate

		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

	} else {
		logger.Info("JWT token validated successfully - Processing %s cycle for user: %s, IP: %s, URL: %s", webCycleType, jwtToken.Email, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		logger.Debug("JWT token details - JWTToken: %v", jwtToken)

		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, jwtToken.AppType.AppName, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, jwtToken.AppType.AppName, uuid, rcuid)
				uuidCookieValue := server_log_recorder.SetUuidValue(jwtToken.Email, flow.Request.URL.Host, flow.Request.Header.Get("MOUUID-Set-Value"), flow.Request.Header.Get("MOUUID"))
				if uuidCookieValue != "" {
					flow.Response.Header.Add("Set-Cookie", uuidCookieValue)
					logger.Debug("Added UUID cookie to response header - CookieValue: %s, ResponseHeaders: %+v",
						uuidCookieValue, flow.Response.Header.Get("Set-Cookie"))
				}
			}
		}
	}
	logger.Info("Completed Shopify base controller processing for %s cycle, IP: %s, URL: %s", webCycleType, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting shopify request handler, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request details - FlowType: %s", flowType)

	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			logger.Info("Shopify non-plus request handler initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken, uuid, rcuid)
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "NonPlus"

			if flowConfig == nil {
				logger.Error("Invalid flow configuration found in the access token for shopify non-plus")
				errContextMap := map[string]string{
					"{ErrorCode}":    "502",
					"{ErrorMessage}": "Internal Server Error",
					"{ErrorBody-1}":  "There are some issues in your configuration.",
					"{ErrorBody-2}":  "Please contact your system administrator.",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
			logger.Debug("Flow configuration for shopify non-plus - FlowConfig: %v", flowConfig)
			logger.Debug("Request details - Path: %v, Host: %v, Method: %v", flow.Request.URL.Path, flow.Request.URL.Host, flow.Request.Method)

			if flowConfig.cloudAccessSecurityBroker && flowConfig.singleSignOn {
				logger.Info("Single Sign On with CASB flow initiated for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid)
				}
				HandleShopifyCASBRequest(flow, jwtToken, uuid, rcuid, appNameForFlow)

			} else if flowConfig.singleSignOn {
				logger.Info("Single Sign On flow initiated for shopify non-plus, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid)
				}
			} else if flowConfig.multiStaffLogin && flowConfig.singleSignOn {
				logger.Info("Single Sign On with Multi-Staff flow initiated for shopify non-plus, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectSSOCredentials(flow, jwtToken, uuid, rcuid)
				}
			} else {
				logger.Error("Invalid flow configuration found for shopify non-plus - FlowConfig: %v, FlowType: %s", flowConfig, flowType)

				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "Plus"
			logger.Info("Shopify plus flow initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			logger.Debug("Request details - Path: %v, Host: %v, Method: %v", flow.Request.URL.Path, flow.Request.URL.Host, flow.Request.Method)
			if strings.HasPrefix(flow.Request.URL.Path, "/saml/consume/organization/") {
				SamlRequestModifier(flow, uuid, rcuid, appNameForFlow)
			}
			HandleShopifyCASBRequest(flow, jwtToken, uuid, rcuid, appNameForFlow)
		}
	}

}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string, uuid string, rcuid string) {
	logger := flow.Log
	logger.Info("Starting shopify response handler, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Response handler details - FlowType: %s", flowType)
	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "NonPlus"
			logger.Info("Shopify non-plus response flow initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken, uuid, rcuid)
			logger.Debug("Flow configuration for shopify non-plus - FlowConfig: %v", flowConfig)

			if flowConfig == nil {
				logger.Error("Invalid flow configuration found in the access token for shopify non-plus response")
				errContextMap := map[string]string{
					"{ErrorCode}":    "502",
					"{ErrorMessage}": "Internal Server Error",
					"{ErrorBody-1}":  "There are some issues in your configuration.",
					"{ErrorBody-2}":  "Please contact your system administrator.",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)

			} else if flowConfig.cloudAccessSecurityBroker {
				logger.Info("Started the CASB response flow for shopify non-plus, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
				HandleShopifyCASBResponse(flow, jwtToken, uuid, rcuid, appNameForFlow)
			} else if flowConfig.singleSignOn || flowConfig.multiStaffLogin {
				logger.Debug("SSO or Multi-Staff response flow - no additional processing required")
				// Do nothing in this case
			} else {
				logger.Error("Invalid flow configuration found in response handler - FlowConfig: %v, FlowType: %s", flowConfig, flowType)

				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			logger.Info("Shopify plus response handler flow initiated, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			appNameForFlow := envConfig.RetrieveStaticEnvConfig().ShopifyAppKey + "Plus"
			HandleShopifyCASBResponse(flow, jwtToken, uuid, rcuid, appNameForFlow)
		}
	}
	logger.Info("Completed shopify response handler processing, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
