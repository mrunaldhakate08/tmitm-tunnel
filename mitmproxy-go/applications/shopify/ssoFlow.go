package shopify

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func InjectSsoPassword(flow *proxy.Flow) {
	if strings.Contains(flow.Request.URL.Host, "accounts.shopify.com") && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "account[password]", "@jayB!sht15")
		if update {
			flow.Request.Body = []byte(updatedValue)
		}
	}
}

func GetAccountCredentials() {
	// Get credentials using mongo db fetch query

}
