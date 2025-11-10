package shopify

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"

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

func (g ShopifyOptionMenuSelector) SelectOption(flow *proxy.Flow) string {
	// Priority 1: Check GraphQL operation name
	graphqlOperation := flow.Request.URL.Query().Get("operationName")
	if graphqlOperation != "" {
		if appName, ok := graphqlOperationToPageMap[graphqlOperation]; ok {
			return appName
		}
	}

	return matchAgainstPathPatterns(flow)
}

func matchAgainstPathPatterns(flow *proxy.Flow) string {

	// Check each pattern against both sources (path and target header)
	for pathRegex, appName := range pathNameToPageMap {
		// Check URL path first
		path := flow.Request.URL.Path
		if matched, _ := pathRegex.MatchString(path); matched {
			return appName
		}

		// Then check target-pathname header
		targetHeader := flow.Request.Header.Get("target-pathname")
		if matched, _ := pathRegex.MatchString(targetHeader); matched {
			return appName
		}
	}

	return ""
}

var pathNameToPageMap = map[*regexp2.Regexp]string{

	//orders
	regexp2.MustCompile(`.*/orders/:orderId/edit(.*)?`, 0):            "orders",
	regexp2.MustCompile(`.*/orders/:orderId(.*)?`, 0):                 "orders",
	regexp2.MustCompile(`.*/orders(?!/:orderId)(.*)?`, 0):             "orders",
	regexp2.MustCompile(`.*/draft_orders/new(.*)?`, 0):                "orders-draft",
	regexp2.MustCompile(`.*/draft_orders/:id(.*)?`, 0):                "orders-draft",
	regexp2.MustCompile(`.*/draft_orders/edit(.*)?`, 0):               "orders-draft",
	regexp2.MustCompile(`.*/draft_orders(?!/new|/:id|/edit)(.*)?`, 0): "orders-draft",
	regexp2.MustCompile(`.*/checkouts/:abandonedCheckoutId(.*)?`, 0):  "orders-abandoned",
	regexp2.MustCompile(`.*/checkouts(.*)?`, 0):                       "orders-abandoned",

	//products
	regexp2.MustCompile(`.*/products/:productId/edit(.*)?`, 0):     "products",
	regexp2.MustCompile(`.*/products/:productId(.*)?`, 0):          "products",
	regexp2.MustCompile(`.*/products/new(.*)?`, 0):                 "products",
	regexp2.MustCompile(`.*/products(?!/:productId|/new)(.*)?`, 0): "products",
	regexp2.MustCompile(`.*/collections/:id/edit(.*)?`, 0):         "products-collections",
	regexp2.MustCompile(`.*/collections/:id(.*)?`, 0):              "products-collections",
	regexp2.MustCompile(`.*/collections/new(.*)?`, 0):              "products-collections",
	regexp2.MustCompile(`.*/collections(?!/:id|/new)(.*)?`, 0):     "products-collections",
	regexp2.MustCompile(`.*/inventory(.*)?`, 0):                    "products-inventory",
	regexp2.MustCompile(`.*/purchase_orders(.*)?`, 0):              "products-purchase-orders",
	regexp2.MustCompile(`.*/transfers(.*)?`, 0):                    "products-transfers",
	regexp2.MustCompile(`.*/gift_cards(.*)?`, 0):                   "products-gift-cards",

	//customers
	regexp2.MustCompile(`.*/customers/segments(.*)?`, 0): "customers-segments",
	regexp2.MustCompile(`.*/customers(.*)?`, 0):          "customers",
	regexp2.MustCompile(`.*/companies(.*)?`, 0):          "customers-companies",

	//marketing
	regexp2.MustCompile(`.*/marketing(?!/campaigns|/reports|/automations)(.*)?`, 0): "marketing",
	regexp2.MustCompile(`.*/marketing/campaigns(.*)?`, 0):                           "marketing-campaigns",
	regexp2.MustCompile(`.*/marketing/reports/channels(.*)?`, 0):                    "marketing-attribution",
	regexp2.MustCompile(`.*/marketing/automations(.*)?`, 0):                         "marketing-automations",

	//discounts
	regexp2.MustCompile(`.*/discounts(.*)?`, 0): "discounts",

	//content
	regexp2.MustCompile(`.*/content/metaobjects(.*)?`, 0): "content-metaobjects",
	regexp2.MustCompile(`.*/content/files(.*)?`, 0):       "content-files",
	regexp2.MustCompile(`.*/content/menus(.*)?`, 0):       "content-menus",
	regexp2.MustCompile(`.*/content/articles(.*)?`, 0):    "content-blog-posts",

	//markets
	regexp2.MustCompile(`.*/markets(.*)?`, 0):  "markets",
	regexp2.MustCompile(`.*/catalogs(.*)?`, 0): "markets-catalogs",

	//analytics
	regexp2.MustCompile(`.*/analytics(?!/reports|/live)(.*)?`, 0): "analytics",
	regexp2.MustCompile(`.*/analytics/reports(.*)?`, 0):           "analytics-reports",
	regexp2.MustCompile(`.*/analytics/live(.*)?`, 0):              "analytics-live-view",
}

var graphqlOperationToPageMap = map[string]string{
	"OrderListData":          "orders",
	"DraftOrderList":         "orders-draft",
	"ProductIndex":           "products",
	"ProductResourcePicker":  "products",
	"PurchaseOrderList":      "products-purchase-orders",
	"InventoryTransfersList": "products-transfers",
	"InventoryItems":         "products-inventory",
}
