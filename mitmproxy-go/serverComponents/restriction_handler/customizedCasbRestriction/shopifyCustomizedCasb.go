package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/shopifyCustomFeature"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedShopifyRequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	logger := flow.Log
	logger.Info("Starting customized Shopify request restriction controller, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Shopify request restriction controller details - AppName: %s", appName)
	resultRestriction := &restrictionStructures.CasbAppAccess{Access: true, AppFound: false}
	var auditData *restrictionStructures.RestrictionAuditContext

	// Check if Shopify custom restrictions are configured
	if token.ShopifyCustomRestriction == nil {
		logger.Debug("No Shopify custom restrictions configured, allowing access")
		return resultRestriction, auditData
	}

	// Check for endpoint-based restrictions first
	endpointRestriction := shopifyCustomFeature.CheckEndpointRestriction(token.ShopifyCustomRestriction, appName)
	if endpointRestriction != nil {
		logger.Info("Endpoint restriction found for appName '%s'", appName)
		resultRestriction.AppFound = true

		if !endpointRestriction.Enabled {
			logger.Info("Request blocked: appName '%s' is disabled, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			resultRestriction.Access = false
			context := map[string]string{
				"{ErrorCode}":    "403",
				"{ErrorMessage}": "Forbidden",
				"{ErrorBody-1}":  "Access to this resource is restricted.",
				"{ErrorBody-2}":  "This feature has been disabled by your administrator.",
			}
			resultRestriction.Template = &restrictionStructures.RestrictionTemplate{
				RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate,
				RestrictionContext:      context,
			}
			auditData = &restrictionStructures.RestrictionAuditContext{
				Details:         "Un-Authorized access to disabled endpoint: " + appName,
				RestrictionType: "SHOPIFY_CUSTOM_ENDPOINT_RESTRICTION",
			}
			return resultRestriction, auditData
		}
	}

	// Handle GraphQL query tag replacement for configured entity types
	// Check all entity configs for this appName
	if configs, ok := shopifyCustomFeature.EntityConfigs[appName]; ok {
		query := flow.Request.URL.Query()
		operationName := query.Get("operationName")

		for _, entityConfig := range configs {
			// Check if this config matches the current operation
			if operationName == entityConfig.GraphQLOperationName {
				endpointRestriction := entityConfig.GetRestriction(token.ShopifyCustomRestriction)
				if endpointRestriction != nil && shopifyCustomFeature.IsValidTagFilter(endpointRestriction.AllowedKeys) {
					if modified := shopifyCustomFeature.HandleGraphQLTagFilter(flow, entityConfig, endpointRestriction.AllowedKeys); modified {
						resultRestriction.AppFound = true
						resultRestriction.Access = true
						return resultRestriction, auditData
					}
				}
			}
		}
	}

	logger.Info("Customized Shopify request restriction controller completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Shopify request restriction controller details - AppName: %s, Access: %t, AuditData: %+v", appName, resultRestriction.Access, auditData)
	return resultRestriction, auditData
}

func customizedShopifyResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	return nil, nil
}
