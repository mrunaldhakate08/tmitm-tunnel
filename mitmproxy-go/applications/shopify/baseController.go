package shopify

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func getApplicationFlowConfigShopifyPlus(jwtToken *jwtOperations.ProxyToken) *shopifyPlusModel {
	return &shopifyPlusModel{
		cloudAccessSecurityBroker: jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb],
	}
}

func getApplicationFlowConfigShopifyNonPlus(jwtToken *jwtOperations.ProxyToken) *shopifyNonPlusModel {
	if (jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeySso] == false && jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyMultiStaff] == false && jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb] == false) || ((jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeySso] == false && jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyMultiStaff] == false) && jwtToken.AppType.Features[envConfig.RetrieveStaticEnvConfig().FeatureNameKeyCasb] == true) {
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
	/*
		Conditions:
			Shopify-NP:
				1) if CASB exists than either Multi-Staff Accounts(MSA) or SOO should also exists    (CASB + SSO) or (CASB + MSA)
				2) if SSO exists than Multi-Staff Accounts should not be present and vice-versa  (SSO) or (MSA)
				3) MSA is a special case of SSO ie; all MSA are SSO but vice versa not true

			Shopify-P
				1) SSO and MSA doesn't exist
				2) Only CASB exists

		SSO and MSA doesn't require cookie encryption
		CASB requires cookie encryption
	*/

	var jwtToken *jwtOperations.ProxyToken
	var err error

	jwtToken, err = jwtOperations.ParseJWTToken(flow.Request.Header.Get("mo-access-auth"))
	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid access token!",
			"{ErrorBody-2}":  "(You are using an invalid access token to access the application. Please re-login and if the issue still persists contact your system admin.)",
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
	} else {

		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, jwtToken.AppType.AppName)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, jwtToken.AppType.AppName)
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string) {
	fmt.Println("flowType - ", flowType)
	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken)
			fmt.Println("flowConfig: ", flowConfig)
			if flowConfig == nil {
				// Throw misconfiguration error
			}
			if flowConfig.cloudAccessSecurityBroker && flowConfig.singleSignOn {
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectSsoPassword(flow, jwtToken)
				}
				HandleShopifyCASBRequest(flow, jwtToken)
			} else if flowConfig.cloudAccessSecurityBroker && flowConfig.multiStaffLogin {
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectMultiStaffCredentials(flow, jwtToken)
				}
				HandleShopifyCASBRequest(flow, jwtToken)
			} else if flowConfig.singleSignOn {
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectSsoPassword(flow, jwtToken)
				}
			} else if flowConfig.multiStaffLogin {
				if flow.Request.URL.Host == "accounts.shopify.com" && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
					InjectMultiStaffCredentials(flow, jwtToken)
				}
			} else {
				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			if strings.HasPrefix(flow.Request.URL.Path, "/saml/consume/organization/") {
				SamlRequestModifier(flow)
			}
			HandleShopifyCASBRequest(flow, jwtToken)
		}
	}

}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, flowType string) {

	switch flowType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyNonPlusFlowKey:
		{
			flowConfig := getApplicationFlowConfigShopifyNonPlus(jwtToken)
			if flowConfig == nil {
				// Throw misconfiguration error
			} else if flowConfig.cloudAccessSecurityBroker {
				HandleShopifyCASBResponse(flow, jwtToken)
			} else if flowConfig.singleSignOn || flowConfig.multiStaffLogin {
				// Do nothing in this case
			} else {
				errContextMap := map[string]string{
					"{ErrorCode}":    "401",
					"{ErrorMessage}": "Un-Authorized Access",
					"{ErrorBody-1}":  "Access to this resource denied due to un-authorized request!",
					"{ErrorBody-2}":  "",
				}

				templatePath := utility.GetWorkingDirectory() + restrictionHandler.UnAuthorizedRestrictionCasbTemplate
				applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
			}
		}
	case envConfig.RetrieveStaticEnvConfig().ShopifyPlusFlowKey:
		{
			HandleShopifyCASBResponse(flow, jwtToken)
		}
	}

}
