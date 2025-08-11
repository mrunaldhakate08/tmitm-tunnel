package applications

import (
	"mitmproxy-go/applications/asana"
	"mitmproxy-go/applications/atlassian"
	"mitmproxy-go/applications/commonApplicationUtiltiy/applicationDomainSelectorUtility"
	deafult_application "mitmproxy-go/applications/default_application"
	"mitmproxy-go/applications/dropbox"
	"mitmproxy-go/applications/figma"
	"mitmproxy-go/applications/github"
	"mitmproxy-go/applications/google"
	"mitmproxy-go/applications/office365"
	"mitmproxy-go/applications/shopify"
	"mitmproxy-go/applications/slack"
	"mitmproxy-go/applications/valgenesis"
	"mitmproxy-go/applications/zoho"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ApplicationSelectorRequest(flow *proxy.Flow) {
	logger.Info("Starting application selector for request processing")
	logger.Debug("Request details - Host: %s", flow.Request.URL.Host)
	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	logger.Debug("Application type - %s", applicationType)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			logger.Info("Shopify application selected")
			shopify.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			logger.Info("Atlassian application selected")
			atlassian.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			logger.Info("Office365 application selected")
			office365.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			logger.Info("Google application selected")
			google.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			logger.Info("Slack application selected")
			slack.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			logger.Info("Github application selected")
			github.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			logger.Info("Asana application selected")
			asana.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			logger.Info("Dropbox application selected")
			dropbox.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			logger.Info("Figma application selected")
			figma.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			logger.Info("Valgenesis application selected")
			valgenesis.RequestModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			logger.Info("Zoho application selected")
			zoho.RequestModifier(flow)
		}
	default:
		{
			logger.Debug("No application selected, checking for access auth header")
			if flow.Request.Header.Get("mo-access-auth") == "" {
				logger.Debug("No access auth header found, closing connection")
				flow.ConnContext.ClientConn.Conn.Close()
				flow.ConnContext.ServerConn.Conn.Close()
			}

			deafult_application.RequestModifier(flow)
		}
	}
}

func ApplicationSelectorResponse(flow *proxy.Flow) {
	logger.Info("Starting application selector for response processing")
	logger.Debug("Response details - Host: %s", flow.Request.URL.Host)
	applicationType := applicationDomainSelectorUtility.GetApplicationType(flow.Request.URL.Host)
	logger.Debug("Application type - %s", applicationType)
	switch applicationType {
	case envConfig.RetrieveStaticEnvConfig().ShopifyAppKey:
		{
			logger.Info("Shopify application selected")
			shopify.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AtlassianAppKey:
		{
			logger.Info("Atlassian application selected")
			atlassian.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().Office365AppKey:
		{
			logger.Info("Office365 application selected")
			office365.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GoogleAppKey:
		{
			logger.Info("Google application selected")
			google.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().SlackAppKey:
		{
			logger.Info("Slack application selected")
			slack.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().GithubAppKey:
		{
			logger.Info("Github application selected")
			github.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().AsanaAppKey:
		{
			logger.Info("Asana application selected")
			asana.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().DropboxAppKey:
		{
			logger.Info("Dropbox application selected")
			dropbox.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().FigmaAppKey:
		{
			logger.Info("Figma application selected")
			figma.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ValgenesisAppKey:
		{
			logger.Info("Valgenesis application selected")
			valgenesis.ResponseModifier(flow)
		}
	case envConfig.RetrieveStaticEnvConfig().ZohoAppKey:
		{
			logger.Info("Zoho application selected")
			zoho.ResponseModifier(flow)
		}
	default:
		{
			logger.Debug("No application selected, checking for access auth header")
			if flow.Request.Header.Get("mo-access-auth") == "" {
				logger.Debug("No access auth header found, closing connection")
				flow.ConnContext.ClientConn.Conn.Close()
				flow.ConnContext.ServerConn.Conn.Close()
			}
			deafult_application.ResponseModifier(flow)
		}
	}
}
