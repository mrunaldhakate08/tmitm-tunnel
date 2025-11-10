package jwtOperations

import (
	"mitmproxy-go/envConfig"
)

var AccessKeyJWT = envConfig.RetrieveAuthConfig().JwtSigningKey
var uuid = "jwtOperations"
var rcuid = "jwtOperations"

type ProxyToken struct {
	Organization               string                    `json:"organization,omitempty"`
	Email                      string                    `json:"email,omitempty"`
	GroupId                    string                    `json:"group-id,omitempty"`
	TenantId                   string                    `json:"tenant-id,omitempty"`
	PolicyId                   string                    `json:"policy-id,omitempty"`
	ApplicationId              string                    `json:"app-id,omitempty"`
	AuthKey                    string                    `json:"auth-key,omitempty"`
	UserKey                    string                    `json:"user-key,omitempty"`
	SessionKey                 string                    `json:"session-key,omitempty"`
	CasbApplication            string                    `json:"casb-application,omitempty"`
	Auditing                   bool                      `json:"auditing,omitempty"`
	RestrictionPolicies        []*RestrictionPolicy      `json:"restriction-policies,omitempty"`
	AppConfig                  *ApplicationConfig        `json:"app-config,omitempty"`
	AppType                    *ApplicationType          `json:"application-type,omitempty"`
	AtlassianCustomRestriction *AtlassianCustomPolicy    `json:"atlassian-custom-restriction"`
	Office365CustomRestriction *Office365CustomPolicy    `json:"office365-custom-restriction"`
	DropboxCustomRestriction   *DropboxCustomPolicy      `json:"dropbox-custom-restriction"`
	ShopifyCustomRestriction   *ShopifyCustomPolicy      `json:"shopify-non-plus-custom-restriction"`
	DeviceRestrictionData      DeviceRestrictionDataType `json:"device-restriction"`
	Expiry                     int64                     `json:"exp"`
}

type ProxyGroupToken struct {
	GroupId                    string                     `json:"group-id,omitempty"`
	AtlassianCustomRestriction *AtlassianCustomPolicy     `json:"atlassian-custom-restriction"`
	Office365CustomRestriction *Office365CustomPolicy     `json:"office365-custom-restriction"`
	DeviceRestrictionData      DeviceRestrictionTokenData `json:"device-restriction"`
	DropboxCustomRestriction   *DropboxCustomPolicy       `json:"dropbox-custom-restriction"`
	ShopifyCustomRestriction   *ShopifyCustomPolicy       `json:"shopify-non-plus-custom-restriction"`
	RestrictionPolicies        []*RestrictionPolicy       `json:"restriction-policies,omitempty"`
	AppConfig                  *ApplicationConfig         `json:"app-config,omitempty"`
	Auditing                   bool                       `json:"auditing,omitempty"`
	Expiry                     int64                      `json:"exp"`
}

type DeviceRestrictionTokenData struct {
	Type              string                    `json:"type,omitempty"`
	DeviceRestriction DeviceRestrictionDataType `json:"data,omitempty"`
}

type DeviceRestrictionDataType struct {
	Enable                  bool              `json:"enable"`
	MacAddress              map[string]string `json:"mac-address"`
	NameID                  string            `json:"name-id"`
	NetworkWhitelisting     bool              `json:"network-whitelisting"`
	AppID                   string            `json:"app-id"`
	PolicyID                string            `json:"policy-id"`
	TenantID                string            `json:"tenant-id"`
	ApplicationType         string            `json:"application-type"`
	PoolWhitelisting        bool              `json:"pool-whitelisting"`
	WhitelistedIPAddresses  []string          `json:"whitelisted-ip-address"`
	WhitelistedMacAddresses []string          `json:"whitelisted-mac-address"`
}

type ApplicationType struct {
	AppName  string          `json:"name,omitempty"`
	Features map[string]bool `json:"features,omitempty"`
}

type RestrictionPolicy struct {
	Type          string   `json:"type,omitempty"`
	Config        []string `json:"config,omitempty"`
	AccessControl string   `json:"access-control,omitempty"`
	Layer         string   `json:"layer,omitempty"`
}

type ApplicationConfig struct {
	AppRestriction       []string                         `json:"app-restriction,omitempty"`
	AppsBlocked          []string                         `json:"app-blocked,omitempty"`
	AppsAllowed          []string                         `json:"app-allowed,omitempty"`
	AppCustomRestriction map[string]*AppCustomRestriction `json:"app-custom-restriction,omitempty"`
}

type AppCustomRestriction struct {
	RestrictionPolicyId string               `json:"restriction-policy-id,omitempty"`
	RestrictionPolicies []*RestrictionPolicy `json:"restriction-policies,omitempty"`
}

// --( Atlassian CASB Customized Restriction  Keys  )--
type AtlassianCustomPolicy struct {
	Jira       AtlassianJira       `json:"jira,omitempty"`
	Confluence AtlassianConfluence `json:"confluence,omitempty"`
}

type Office365CustomPolicy struct {
	Onedrive   Office365CopyAndDeletePolicy `json:"onedrive,omitempty"`
	Sharepoint Office365CopyAndDeletePolicy `json:"sharepoint,omitempty"`
}

type Office365CopyAndDeletePolicy struct {
	DisableFileCopy   bool `json:"disable_file_copy,omitempty"`
	DisableFileDelete bool `json:"disable_file_delete,omitempty"`
}
type AtlassianJira struct {
	ProjectAccess AtlassianJiraProject `json:"project_access,omitempty"`
}

type AtlassianConfluence struct {
	SpaceAccess AtlassianConfluenceSpace `json:"space_access,omitempty"`
}

type AtlassianJiraProject struct {
	Boards       []JiraBoard `json:"boards,omitempty"`
	ParentAccess bool        `json:"parent_access,omitempty"`
}

type AtlassianConfluenceSpace struct {
	List         []ConfluenceSpace `json:"list,omitempty"`
	ParentAccess bool              `json:"parent_access,omitempty"`
}

type JiraBoard struct {
	Name   string `json:"name,omitempty"`
	Access bool   `json:"access,omitempty"`
}

type ConfluenceSpace struct {
	Name   string `json:"name,omitempty"`
	Access bool   `json:"access,omitempty"`
}

// --( Generate Token API Structure  )--
type apiResponseJsonAccessJWT struct {
	Status  string `json:"status"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		JwtToken string `json:"jwtToken"`
	} `json:"data"`
}

type DropboxCustomPolicy struct {
	Dropbox DropboxCopyAndDeletePolicy `json:"dropbox,omitempty"`
}

type DropboxCopyAndDeletePolicy struct {
	DisableFileCopy   bool `json:"disable_file_copy,omitempty"`
	DisableFileDelete bool `json:"disable_file_delete,omitempty"`
}

// --( Shopify CASB Customized Restriction  Keys  )--
type ShopifyCustomPolicy struct {
	Orders                 *ShopifyEndpointRestriction `json:"orders,omitempty"`
	OrdersDraft            *ShopifyEndpointRestriction `json:"orders_draft,omitempty"`
	OrdersAbandoned        *ShopifyEndpointRestriction `json:"orders_abandoned,omitempty"`
	Products               *ShopifyEndpointRestriction `json:"products,omitempty"`
	ProductsCollections    *ShopifyEndpointRestriction `json:"products_collections,omitempty"`
	ProductsInventory      *ShopifyEndpointRestriction `json:"products_inventory,omitempty"`
	ProductsPurchaseOrders *ShopifyEndpointRestriction `json:"products_purchase_orders,omitempty"`
	ProductsTransfers      *ShopifyEndpointRestriction `json:"products_transfers,omitempty"`
	ProductsGiftCards      *ShopifyEndpointRestriction `json:"products_gift_cards,omitempty"`
	CustomersSegments      *ShopifyEndpointRestriction `json:"customers_segments,omitempty"`
	CustomersCompanies     *ShopifyEndpointRestriction `json:"customers_companies,omitempty"`
	Marketing              *ShopifyEndpointRestriction `json:"marketing,omitempty"`
	MarketingCampaigns     *ShopifyEndpointRestriction `json:"marketing_campaigns,omitempty"`
	MarketingAttribution   *ShopifyEndpointRestriction `json:"marketing_attribution,omitempty"`
	MarketingAutomations   *ShopifyEndpointRestriction `json:"marketing_automations,omitempty"`
	Discounts              *ShopifyEndpointRestriction `json:"discounts,omitempty"`
	ContentMetaobjects     *ShopifyEndpointRestriction `json:"content_metaobjects,omitempty"`
	ContentFiles           *ShopifyEndpointRestriction `json:"content_files,omitempty"`
	ContentMenus           *ShopifyEndpointRestriction `json:"content_menus,omitempty"`
	ContentBlogPosts       *ShopifyEndpointRestriction `json:"content_blog_posts,omitempty"`
	Markets                *ShopifyEndpointRestriction `json:"markets,omitempty"`
	MarketsCatalogs        *ShopifyEndpointRestriction `json:"markets_catalogs,omitempty"`
	Analytics              *ShopifyEndpointRestriction `json:"analytics,omitempty"`
	AnalyticsReports       *ShopifyEndpointRestriction `json:"analytics_reports,omitempty"`
	AnalyticsLiveView      *ShopifyEndpointRestriction `json:"analytics_live_view,omitempty"`
}

type ShopifyEndpointRestriction struct {
	Enabled     bool     `json:"enabled,omitempty"`
	AllowedKeys []string `json:"allowedKeys,omitempty"`
}
