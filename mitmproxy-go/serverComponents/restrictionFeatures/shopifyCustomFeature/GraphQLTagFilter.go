package shopifyCustomFeature

import (
	"encoding/json"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"strings"

	"github.com/dlclark/regexp2"
)

// EntityConfig represents configuration for GraphQL entity operations
type EntityConfig struct {
	AppName              string
	GraphQLOperationName string
	QueryFieldName       string // Field name in variables that contains the query (default: "query")
	GetRestriction       func(*jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction
}

// entityConfigs maps appName to a list of configurations
var EntityConfigs = map[string][]*EntityConfig{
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

// endpointRestrictionMap maps appName to a function that retrieves the corresponding restriction
var EndpointRestrictionMap = map[string]func(*jwtOperations.ShopifyCustomPolicy) *jwtOperations.ShopifyEndpointRestriction{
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

// CheckEndpointRestriction checks if there's an endpoint restriction for the given appName
func CheckEndpointRestriction(shopifyRestriction *jwtOperations.ShopifyCustomPolicy, appName string) *jwtOperations.ShopifyEndpointRestriction {
	if shopifyRestriction == nil {
		return nil
	}
	if getter, ok := EndpointRestrictionMap[appName]; ok {
		return getter(shopifyRestriction)
	}
	return nil
}

// IsEndpointEnabled checks if an endpoint is enabled for the given appName
func IsEndpointEnabled(shopifyRestriction *jwtOperations.ShopifyCustomPolicy, appName string) bool {
	endpointRestriction := CheckEndpointRestriction(shopifyRestriction, appName)
	if endpointRestriction == nil {
		return true
	}
	return endpointRestriction.Enabled
}

// IsValidTagFilter checks if the tag filter is valid (not empty and not just "*")
func IsValidTagFilter(allowedKeys []string) bool {
	return len(allowedKeys) > 0 && !(len(allowedKeys) == 1 && allowedKeys[0] == "*")
}

// HandleGraphQLTagFilter handles tag filtering for GraphQL operations by modifying the variables query parameter
func HandleGraphQLTagFilter(flow *proxy.Flow, entityConfig *EntityConfig, allowedKeys []string) bool {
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
	tagQuery := BuildTagQueryForGraphQL(allowedKeys)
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
	newQuery := MergeTagQuery(currentQuery, tagQuery)
	variables[queryFieldName] = newQuery

	// Remove savedSearchId if present, as it cannot be used together with query
	// Shopify GraphQL API doesn't allow both savedSearchId and query arguments together
	delete(variables, "savedSearchId")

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

// BuildTagQueryForGraphQL builds a tag query string for GraphQL with OR logic
// For single tag: tag:"tagName"
// For multiple tags: tag:"tag1" OR tag:"tag2" OR tag:"tag3"
func BuildTagQueryForGraphQL(allowedKeys []string) string {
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

// MergeTagQuery merges the new tag query with existing query string
// If existing query has tags, replaces them with the new tag query
// If no existing query, returns just the tag query
func MergeTagQuery(existingQuery, tagQuery string) string {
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
