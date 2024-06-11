package applications

import (
	"mitmproxy-go/envConfig"
	"regexp"
)

var (
	ShopifyDomainPattern   = regexp.MustCompile(`^[a-zA-Z0-9-]+\.shopify\.com$|^[a-zA-Z0-9-]+\.shopifycloud\.com$|^[a-zA-Z0-9-]+\.shopifyapps\.com$|^[a-zA-Z0-9-]+\.shopifysvc\.com$`)
	AtlassianDomainPattern = regexp.MustCompile(`^[a-zA-Z0-9-]+\.atlassian\.com$|^[a-zA-Z0-9-]+\.atlassian\.net$|^[a-zA-Z0-9-]+\.shopifyapps\.com$|^[a-zA-Z0-9-]+\.shopifysvc\.com$|^[a-zA-Z0-9-]+\.us-east-1\.prod\.public\.atl-paas\.net$|^[a-zA-Z0-9-]+\.prod\.atl-paas\.net$|^[a-zA-Z0-9-]+\.media\.atlassian\.com$|^[a-zA-Z0-9-]+\.services\.atlassian\.com$|^[a-zA-Z0-9-]+\.cloudfront\.net$|^[a-zA-Z0-9-]+\.prod-east\.frontend\.public\.atl-paas\.net$`)
	GoogleDomainPattern    = regexp.MustCompile(`^[a-zA-Z0-9-]+\.google\.com$|^[a-zA-Z0-9-]+\.googleusercontent\.com$|^[a-zA-Z0-9-]+\.clients6+\.google\.com$`) //|^[a-zA-Z0-9-]+\.gstatic\.com$
	MicrosoftDomainPattern = regexp.MustCompile(`[a-zA-Z0-9-]+\.microsoftonline\.com$|^[a-zA-Z0-9-]+\.office\.com$|^[a-zA-Z0-9-]+\.microsoft\.com$|^[a-zA-Z0-9-]+\.microsoft\.net$|^[a-zA-Z0-9-]+\.sharepoint\.com$|^[a-zA-Z0-9-]+\.sharepointonline\.com$|^[a-zA-Z0-9-]+\.microsoft365\.com$|^[a-zA-Z0-9-]+\.live\.com$|^[a-zA-Z0-9-]+\.msftauth\.net$|^[a-zA-Z0-9-]+\.msauth\.net$|^[a-zA-Z0-9-]+\.microsoftazuread-sso\.com$|^[a-zA-Z0-9-]+\.officeapps\.live\.com$`)
)

func getApplicationType(host string) string {
	switch {
	case ShopifyDomainPattern.MatchString(host):
		return envConfig.RetrieveStaticEnvConfig().ShopifyAppKey
	case AtlassianDomainPattern.MatchString(host):
		return envConfig.RetrieveStaticEnvConfig().AtlassianAppKey
	case GoogleDomainPattern.MatchString(host):
		return envConfig.RetrieveStaticEnvConfig().GoogleAppKey
	case MicrosoftDomainPattern.MatchString(host):
		return envConfig.RetrieveStaticEnvConfig().Office365AppKey
	default:
		return "default_application"
	}
}
