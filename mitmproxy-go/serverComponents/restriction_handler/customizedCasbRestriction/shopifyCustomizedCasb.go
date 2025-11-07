package customizedCasbRestriction

import (
	"encoding/json"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"strings"

	"github.com/dlclark/regexp2"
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
	endpointRestriction := checkEndpointRestriction(token.ShopifyCustomRestriction, appName)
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
	if configs, ok := entityConfigs[appName]; ok {
		q := flow.Request.URL.Query()
		operationName := q.Get("operationName")

		for _, entityConfig := range configs {
			// Check if this config matches the current operation
			if operationName == entityConfig.GraphQLOperationName {
				endpointRestriction := entityConfig.GetRestriction(token.ShopifyCustomRestriction)
				if endpointRestriction != nil && isValidTagFilter(endpointRestriction.AllowedKeys) {
					if modified := handleGraphQLTagFilter(flow, entityConfig, endpointRestriction.AllowedKeys); modified {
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

// Helper functions for entity configuration
func isValidTagFilter(allowedKeys []string) bool {
	return len(allowedKeys) > 0 && !(len(allowedKeys) == 1 && allowedKeys[0] == "*")
}

// handleGraphQLTagFilter handles tag filtering for GraphQL operations by modifying the variables query parameter
func handleGraphQLTagFilter(flow *proxy.Flow, entityConfig *EntityConfig, allowedKeys []string) bool {
	q := flow.Request.URL.Query()
	operationName := q.Get("operationName")

	// Check if this is the GraphQL operation we're looking for
	if operationName != entityConfig.GraphQLOperationName {
		return false
	}

	// Get the variables parameter (q.Get() already URL-decodes)
	variablesStr := q.Get("variables")
	if variablesStr == "" {
		return false
	}

	// Parse the JSON variables
	var variables map[string]interface{}
	if err := json.Unmarshal([]byte(variablesStr), &variables); err != nil {
		return false
	}

	// Build tag query with OR logic
	tagQuery := buildTagQueryForGraphQL(allowedKeys)
	if tagQuery == "" {
		return false
	}

	// Determine the query field name (default to "query" if not specified)
	queryFieldName := entityConfig.QueryFieldName
	if queryFieldName == "" {
		queryFieldName = "query"
	}

	// Update or add the query field in variables
	currentQuery, _ := variables[queryFieldName].(string)
	newQuery := mergeTagQuery(currentQuery, tagQuery)
	variables[queryFieldName] = newQuery

	// Remove savedSearchId if present, as it cannot be used together with query
	// Shopify GraphQL API doesn't allow both savedSearchId and query arguments together
	if _, exists := variables["savedSearchId"]; exists {
		delete(variables, "savedSearchId")
	}

	// Re-encode variables as JSON
	updatedVariablesBytes, err := json.Marshal(variables)
	if err != nil {
		return false
	}

	// Set the variables - q.Encode() will handle URL encoding
	q.Set("variables", string(updatedVariablesBytes))

	// Update the request URL
	newURL := *flow.Request.URL
	newURL.RawQuery = q.Encode()
	flow.Request.URL = &newURL

	return true
}

// buildTagQueryForGraphQL builds a tag query string for GraphQL with OR logic
// For single tag: tag:"tagName"
// For multiple tags: tag:"tag1" OR tag:"tag2" OR tag:"tag3"
func buildTagQueryForGraphQL(allowedKeys []string) string {
	if len(allowedKeys) == 0 {
		return ""
	}

	if len(allowedKeys) == 1 {
		return `tag:"` + allowedKeys[0] + `"`
	}

	// Build OR query: tag:"tag1" OR tag:"tag2" OR tag:"tag3"
	tagQueries := make([]string, len(allowedKeys))
	for i, tag := range allowedKeys {
		tagQueries[i] = `tag:"` + tag + `"`
	}
	return strings.Join(tagQueries, " OR ")
}

// mergeTagQuery merges the new tag query with existing query string
// If existing query has tags, replaces them with the new tag query
// If no existing query, returns just the tag query
func mergeTagQuery(existingQuery, tagQuery string) string {
	if existingQuery == "" {
		return tagQuery
	}

	// If existing query contains tag filtering, replace it
	if strings.Contains(existingQuery, "tag:") {
		tagPattern := regexp2.MustCompile(`\s*(?:AND\s+|OR\s+)?tag:"[^"]*"(?:\s+OR\s+tag:"[^"]*")*\s*(?:AND\s+|OR\s+)?`, regexp2.IgnoreCase)

		tagIndex := strings.Index(existingQuery, "tag:")
		beforeTag := ""
		if tagIndex > 0 {
			beforeTag = strings.TrimSpace(existingQuery[:tagIndex])
		}

		replaced, _ := tagPattern.Replace(existingQuery, " "+tagQuery+" ", -1, -1)
		result := strings.TrimSpace(replaced)

		if result == "" {
			return tagQuery
		}

		if beforeTag != "" {
			// Check if the result already has AND/OR before tagQuery
			tagQueryIndex := strings.Index(result, tagQuery)
			if tagQueryIndex > 0 {
				beforeTagQuery := strings.TrimSpace(result[:tagQueryIndex])
				afterTagQuery := ""
				if tagQueryIndex+len(tagQuery) < len(result) {
					afterTagQuery = strings.TrimSpace(result[tagQueryIndex+len(tagQuery):])
				}
				// If beforeTagQuery doesn't end with AND/OR, and beforeTag doesn't end with AND/OR,
				// we need to add AND connector
				if beforeTagQuery != "" &&
					!strings.HasSuffix(beforeTagQuery, "AND") &&
					!strings.HasSuffix(beforeTagQuery, "OR") &&
					!strings.HasSuffix(beforeTag, "AND") &&
					!strings.HasSuffix(beforeTag, "OR") {
					if afterTagQuery != "" {
						result = beforeTagQuery + " AND " + tagQuery + " " + afterTagQuery
					} else {
						result = beforeTagQuery + " AND " + tagQuery
					}
				}
			}
		}

		// Clean up any double spaces
		for strings.Contains(result, "  ") {
			result = strings.ReplaceAll(result, "  ", " ")
		}

		return result
	}

	// Combine existing query with tag query using AND
	return existingQuery + " AND " + tagQuery
}

func checkEndpointRestriction(shopifyRestriction *jwtOperations.ShopifyCustomPolicy, appName string) *jwtOperations.ShopifyEndpointRestriction {
	if shopifyRestriction == nil {
		return nil
	}
	if getter, ok := endpointRestrictionMap[appName]; ok {
		return getter(shopifyRestriction)
	}
	return nil
}

func IsEndpointEnabled(shopifyRestriction *jwtOperations.ShopifyCustomPolicy, appName string) bool {
	endpointRestriction := checkEndpointRestriction(shopifyRestriction, appName)
	if endpointRestriction == nil {
		return true
	}
	return endpointRestriction.Enabled
}

// endpointRestrictionMap maps appName to a function that retrieves the corresponding restriction
var endpointRestrictionMap = map[string]func(*jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction{
	"orders": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction { return p.Orders },
	"orders-draft": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.OrdersDraft
	},
	"orders-abandoned": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.OrdersAbandoned
	},
	"products": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.Products
	},
	"products-collections": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ProductsCollections
	},
	"products-inventory": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ProductsInventory
	},
	"products-purchase-orders": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ProductsPurchaseOrders
	},
	"products-transfers": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ProductsTransfers
	},
	"products-gift-cards": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ProductsGiftCards
	},
	"customers-segments": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.CustomersSegments
	},
	"customers-companies": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.CustomersCompanies
	},
	"customers": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.CustomersCompanies
	}, // Map customers to companies
	"marketing": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.Marketing
	},
	"marketing-campaigns": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.MarketingCampaigns
	},
	"marketing-attribution": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.MarketingAttribution
	},
	"marketing-automations": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.MarketingAutomations
	},
	"discounts": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.Discounts
	},
	"content-metaobjects": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ContentMetaobjects
	},
	"content-files": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ContentFiles
	},
	"content-menus": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ContentMenus
	},
	"content-blog-posts": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.ContentBlogPosts
	},
	"markets": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction { return p.Markets },
	"markets-catalogs": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.MarketsCatalogs
	},
	"analytics": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.Analytics
	},
	"analytics-reports": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.AnalyticsReports
	},
	"analytics-live-view": func(p *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
		return p.AnalyticsLiveView
	},
}

type EntityConfig struct {
	AppName              string
	GraphQLOperationName string
	QueryFieldName       string // Field name in variables that contains the query (default: "query")
	GetRestriction       func(*jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction
}

// entityConfigs maps appName to a list of configurations
var entityConfigs = map[string][]*EntityConfig{
	"orders": {
		{
			AppName:              "orders",
			GraphQLOperationName: "OrderListData",
			QueryFieldName:       "query",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.Orders
			},
		},
	},
	"orders-draft": {
		{
			AppName:              "orders-draft",
			GraphQLOperationName: "DraftOrderList",
			QueryFieldName:       "query",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.OrdersDraft
			},
		},
	},
	"products": {
		{
			AppName:              "products",
			GraphQLOperationName: "ProductIndex",
			QueryFieldName:       "query",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.Products
			},
		},
		{
			AppName:              "products",
			GraphQLOperationName: "ProductResourcePicker",
			QueryFieldName:       "productsSearchQuery",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.Products
			},
		},
	},
	"products-purchase-orders": {
		{
			AppName:              "products-purchase-orders",
			GraphQLOperationName: "PurchaseOrderList",
			QueryFieldName:       "query",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.ProductsPurchaseOrders
			},
		},
	},
	"products-transfers": {
		{
			AppName:              "products-transfers",
			GraphQLOperationName: "InventoryTransfersList",
			QueryFieldName:       "query",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.ProductsTransfers
			},
		},
	},
	"products-inventory": {
		{
			AppName:              "products-inventory",
			GraphQLOperationName: "InventoryItems",
			QueryFieldName:       "query",
			GetRestriction: func(policy *jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction {
				return policy.ProductsInventory
			},
		},
	},
}
