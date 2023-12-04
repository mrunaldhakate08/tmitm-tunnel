package applications

import (
	"fmt"
	"mitmproxy-go/applications/shopify"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)
	fmt.Println("applicationType: ", applicationType)
	switch applicationType {
	case "shopify":
		{
			shopify.RequestModifier(flow)
		}
	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {

	applicationType := getApplicationType(flow.Request.URL.Host)

	switch applicationType {
	case "shopify":
		{
			shopify.ResponseModifier(flow)
		}
	}
}
