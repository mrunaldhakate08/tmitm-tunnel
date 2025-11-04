package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/url"

	"github.com/dlclark/regexp2"
)

type shopifyPlusModel struct {
	cloudAccessSecurityBroker bool
}

type shopifyNonPlusModel struct {
	singleSignOn              bool
	multiStaffLogin           bool
	cloudAccessSecurityBroker bool
}
type ShopifyOptionMenuSelector struct {
}

var uriKeys = map[*regexp2.Regexp]string{

	//orders
	regexp2.MustCompile(`.*/orders(.*)?`, 0):       "orders",
	regexp2.MustCompile(`.*/draft_orders(.*)?`, 0): "orders",
	regexp2.MustCompile(`.*/checkouts(.*)?`, 0):    "orders",

	//products
	regexp2.MustCompile(`.*/products(.*)?`, 0):        "products",
	regexp2.MustCompile(`.*/collections(.*)?`, 0):     "products",
	regexp2.MustCompile(`.*/inventory(.*)?`, 0):       "products",
	regexp2.MustCompile(`.*/purchase_orders(.*)?`, 0): "products",
	regexp2.MustCompile(`.*/transfers(.*)?`, 0):       "products",
	regexp2.MustCompile(`.*/gift_cards(.*)?`, 0):      "products",
	regexp2.MustCompile(`.*/catalog(.*)?`, 0):         "products",

	//customers
	regexp2.MustCompile(`.*/customers/(.*)?`, 0):          "customers",
	regexp2.MustCompile(`.*/customers/segments/(.*)?`, 0): "customers",
	regexp2.MustCompile(`.*/companies/(.*)?`, 0):          "customers",

	//analytics
	regexp2.MustCompile(`.*/analytics/(.*)?`, 0):        "analytics",
	regexp2.MustCompile(`.*/analytics/reports(.*)?`, 0): "analytics",
	regexp2.MustCompile(`.*/analytics/live(.*)?`, 0):    "analytics",

	//marketing
	regexp2.MustCompile(`.*/marketing(.*)?`, 0):             "marketing",
	regexp2.MustCompile(`.*/marketing/reports(.*)?`, 0):     "marketing",
	regexp2.MustCompile(`.*/analytics/automations(.*)?`, 0): "marketing",

	//discounts
	regexp2.MustCompile(`.*/discounts(.*)?`, 0): "discounts",

	//content
	regexp2.MustCompile(`.*/content/metaobjects(.*)?`, 0): "content",
	regexp2.MustCompile(`.*/content/files(.*)?`, 0):       "content",
	regexp2.MustCompile(`.*/content/menus(.*)?`, 0):       "content",
	regexp2.MustCompile(`.*/content/articles(.*)?`, 0):    "content",

	//markets
	regexp2.MustCompile(`.*/markets(.*)?`, 0):  "markets",
	regexp2.MustCompile(`.*/catalogs(.*)?`, 0): "markets",
}

func (g ShopifyOptionMenuSelector) SelectOption(flow *proxy.Flow) string {
	path := flow.Request.URL.Path
	rawQuery := flow.Request.URL.RawQuery
	fmt.Printf("Evaluating Shopify menu selection, path: %s, rawQuery: %s\n", path, rawQuery)

	// Try URL-based regex matching first (existing behaviour)
	pathWithQuery := path
	if rawQuery != "" {
		pathWithQuery = path + "?" + rawQuery
	}

	for pathRegex, shopifyMenu := range uriKeys {
		if matched, _ := pathRegex.MatchString(path); matched {
			fmt.Printf("URL regex matched: %s -> %s\n", path, shopifyMenu)
			return shopifyMenu
		}
		if rawQuery != "" {
			if matched, _ := pathRegex.MatchString(pathWithQuery); matched {
				fmt.Printf("URL regex matched (with query): %s -> %s\n", pathWithQuery, shopifyMenu)
				return shopifyMenu
			}
		}
	}

	// If no regex match, look for operationName in the query string
	if rawQuery != "" {
		parsedQuery, err := url.ParseQuery(rawQuery)
		if err == nil {
			operationName := parsedQuery.Get("operationName")
			fmt.Printf("Parsed operationName: %s\n", operationName)
			if operationName != "" {
				if pageName, exists := operationNameToPageMap[operationName]; exists {
					fmt.Printf("Operation name matched: %s -> %s\n", operationName, pageName)
					return pageName
				}
			}
		}
	}

	if flow.Request.URL.Host == "admin.shopify.com" {
		return "shopify"
	}

	return "public"
}

var operationNameToPageMap = map[string]string{
	"OrderListInitial":                           "orders",
	"OrderListData":                              "orders",
	"OrderListOrdersSavedViews":                  "orders",
	"DraftOrderSavedSearches":                    "orders",
	"DraftOrderList":                             "orders",
	"AbandonedCheckouts":                         "orders",
	"OrdersListFiltersQuery_ordersListFilters_1": "orders",
	"OrdersListPaginatedFilterChoicesQuery":      "orders",
	"AbandonedCheckoutSellingCountries":          "orders",
	"ProductIndex":                               "products",
	"ProductIndexSavedSearch":                    "products",
	"ProductFilterValues":                        "products",
	"SalesChannelsBulkModal":                     "products",
	"CollectionList_collections_1":               "products",
	"InventoryItems":                             "products",
	"InitialInventoryList":                       "products",
	"CollectionDetailsQuery_0":                   "products",
	"InventoryPropertiesQuery":                   "products",
	"PurchaseOrderList":                          "products",
	"PurchaseOrderListEmptyState":                "products",
	"PurchaseOrderTags":                          "products",
	"InventoryTransfersList":                     "products",
	"GiftCardListEmptyState":                     "products",
	"ReorderValidationQuery":                     "products",
	"GiftCardList":                               "products",
	"GiftCardCapabilitiesQuery":                  "products",
	"GiftCardDetails":                            "products",
	"CustomerDetails":                            "customers",
	"CustomerLastOrder":                          "customers",
	"CustomerSegmentMembersEmptyState":           "customers",
	"CustomerTotalV2":                            "customers",
	"CustomerPaymentMethodsList":                 "customers",
	"SegmentList":                                "customers",
	"CompanyList":                                "customers",
	"CompanyCatalogEmptyState":                   "customers",
	"StaffMemberAccessConditions":                "customers",
	"CustomerListSegmentMembers":                 "customers",
	"SegmentFiltersBySourceV2":                   "customers",
	"SegmentFiltersV2":                           "customers",
	"CustomerImportDetails":                      "customers",
	"MarketingAppsAggregatedSummaryIndex":        "marketing",
	"MarketingOverview":                          "marketing",
	"MarketingChannelIcons":                      "marketing",
	"AutomationsIndex":                           "marketing",
	"AutomationMarketingEventIds":                "marketing",
	"FlowAppPermissions":                         "marketing",
	"ManagedMarketsAccountData":                  "marketing",
	"SurfaceGuides":                              "marketing",
	"DismissibleElement":                         "marketing",
	"PromotableAppsByKeysQuery":                  "marketing",
	"DiscountCodeCountQuery":                     "discounts",
	"DiscountNodes":                              "discounts",
	"DiscountFunctionsQuery":                     "discounts",
	"MetaobjectDefinitionsIndex":                 "content",
	"MetaobjectDefinitionFilterValues":           "content",
	"FilesQuery":                                 "content",
	"FilesManagerFiles":                          "content",
	"MenuIndex":                                  "content",
	"MenuDetailsQuery":                           "content",
	"ArticleList":                                "content",
	"AllArticleTags":                             "content",
	"MarketsShippingSettings":                    "markets",
	"ManagedMarketsPhase":                        "markets",
	"MarketsIndexV2":                             "markets",
	"SuggestedMarkets":                           "markets",
	"CatalogsNextQuery":                          "markets",
	"CatalogListIndexFilteringMarketTypeCount":   "markets",
	"CatalogListOperationNext":                   "markets",
	"AnalyticsIssues":                            "analytics",
	"PaginatedMetricsListQuery":                  "analytics",
	"ShopifyMetricByHandle":                      "analytics",
	"MetricDashboardByAdminSurfaceQuery":         "analytics",
	"ShopLocation":                               "analytics",
}
