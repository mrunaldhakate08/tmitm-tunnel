package applications

import "regexp"

var (
	ShopifyDomainPattern   = regexp.MustCompile(`^[a-zA-Z0-9-]+\.shopify\.com$|^[a-zA-Z0-9-]+\.shopifycloud\.com$|^[a-zA-Z0-9-]+\.shopifyapps\.com$|^[a-zA-Z0-9-]+\.shopifysvc\.com$`)
	AtlassianDomainPattern = regexp.MustCompile(`^[a-zA-Z0-9-]+\.atlassian\.com$|^[a-zA-Z0-9-]+\.atlassian\.net$|^[a-zA-Z0-9-]+\.shopifyapps\.com$|^[a-zA-Z0-9-]+\.shopifysvc\.com$|^[a-zA-Z0-9-]+\.us-east-1\.prod\.public\.atl-paas\.net$|^[a-zA-Z0-9-]+\.prod\.atl-paas\.net$|^[a-zA-Z0-9-]+\.media\.atlassian\.com$|^[a-zA-Z0-9-]+\.services\.atlassian\.com$|^[a-zA-Z0-9-]+\.cloudfront\.net$|^[a-zA-Z0-9-]+\.prod-east\.frontend\.public\.atl-paas\.net$`)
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
