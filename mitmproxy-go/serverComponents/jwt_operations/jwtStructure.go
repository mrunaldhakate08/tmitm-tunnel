package jwtOperations

import (
	"mitmproxy-go/envConfig"
)

var AccessKeyJWT = envConfig.RetrieveAuthConfig().SigningKey
var uuid = "jwtOperations"
var rcuid = "jwtOperations"

type ProxyToken struct {
	Organization        string               `json:"organization,omitempty"`
	Email               string               `json:"email,omitempty"`
	GroupId             string               `json:"group-id,omitempty"`
	AuthKey             string               `json:"auth-key,omitempty"`
	CasbApplication     string               `json:"casb-application,omitempty"`
	RestrictionPolicies []*RestrictionPolicy `json:"restriction-policies,omitempty"`
	AppConfig           *ApplicationConfig   `json:"app-config,omitempty"`
}

type RestrictionPolicy struct {
	Type          string   `json:"type,omitempty"`
	Config        []string `json:"config,omitempty"`
	AccessControl string   `json:"access-control,omitempty"`
}

type ApplicationConfig struct {
	AppRestriction       []string                         `json:"app-restriction,omitempty"`
	AppsBlocked          []string                         `json:"app-blocked,omitempty"`
	AppsAllowed          []string                         `json:"app-allowed,omitempty"`
	AppCustomRestriction map[string]*AppCustomRestriction `json:"app-custom-restriction,omitempty"`
}

type AppCustomRestriction struct {
	RestrictionPolicies []*RestrictionPolicy `json:"restriction-policies,omitempty"`
}

type apiResponseJsonAccessJWT struct {
	Status  string `json:"status"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		JwtToken string `json:"jwtToken"`
	} `json:"data"`
}
