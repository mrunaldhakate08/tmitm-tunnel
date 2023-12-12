package applications

import "regexp"

var (
	ShopifyDomainPattern   = regexp.MustCompile(`^[a-zA-Z0-9-]+\.shopify\.com$|^[a-zA-Z0-9-]+\.shopifycloud\.com$|^[a-zA-Z0-9-]+\.shopifyapps\.com$|^[a-zA-Z0-9-]+\.shopifysvc\.com$`)
	AtlassianDomainPattern = regexp.MustCompile(`^[a-zA-Z0-9-]+\.atlassian\.com$`)
	GoogleDomainPattern    = regexp.MustCompile(`^[a-zA-Z0-9-]+\.google\.com$`)
)

func getApplicationType(host string) string {
	switch {
	case ShopifyDomainPattern.MatchString(host):
		return "shopify"
	case AtlassianDomainPattern.MatchString(host):
		return "atlassian"
	case GoogleDomainPattern.MatchString(host):
		return "google"
	default:
		return "default_application"
	}
}
