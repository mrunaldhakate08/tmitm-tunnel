package dbModels

import (
	"go.mongodb.org/mongo-driver/bson/primitive"
)

type ShopifyNonPlus struct {
	ID                            primitive.ObjectID            `bson:"_id,omitempty" json:"_id,omitempty"`
	Identifier                    string                        `bson:"identifier" json:"identifier"`
	StoreDomain                   string                        `bson:"store_domain" json:"store_domain"`
	TenantID                      primitive.ObjectID            `bson:"tenant_id,omitempty" json:"tenant_id,omitempty"`
	AuthenticationID              *primitive.ObjectID           `bson:"authentication_id,omitempty" json:"authentication_id,omitempty"`
	ApiKey                        string                        `bson:"api_key" json:"api_key"`
	Users                         []UsersSchemaShopifyNonPlus   `bson:"users" json:"users"`
	AuthenticationSamlIDPMetaData AuthenticationSamlIDPMetaData `bson:"authentication_saml_idp_metadata,omitempty" json:"authentication_saml_idp_metadata,omitempty"`
	Status                        bool                          `bson:"status" json:"status"`
	CreatedAt                     primitive.DateTime            `bson:"created_at,omitempty" json:"created_at,omitempty"`
	UpdatedAt                     primitive.DateTime            `bson:"updated_at,omitempty" json:"updated_at,omitempty"`
}

type UsersSchemaShopifyNonPlus struct {
	UserName string `bson:"username" json:"username"`
	Password string `bson:"password" json:"password"`
	IvKey    string `bson:"iv_key" json:"iv_key"`
}

type AuthenticationSamlIDPMetaData struct {
	EntityID              string     `bson:"entity_id,omitempty" json:"entity_id,omitempty"`
	LoginURL              string     `bson:"login_url,omitempty" json:"login_url,omitempty"`
	LogoutURL             string     `bson:"logout_url,omitempty" json:"logout_url,omitempty"`
	X509Certificate       string     `bson:"x_509_certificate,omitempty" json:"x_509_certificate,omitempty"`
	PrivateKeyCertificate string     `bson:"private_key_certificate,omitempty" json:"private_key_certificate,omitempty"`
	SPMetaData            SPMetaData `bson:"sp_metadata,omitempty" json:"sp_metadata,omitempty"`
}

type SPMetaData struct {
	EntityID          string `bson:"entity_id,omitempty" json:"entity_id,omitempty"`
	ACSURL            string `bson:"acs_url,omitempty" json:"acs_url,omitempty"`
	SPX509Certificate string `bson:"sp_x_509_certificate,omitempty" json:"sp_x_509_certificate,omitempty"`
	BindingType       string `bson:"binding_type,omitempty" json:"binding_type,omitempty"`
}
