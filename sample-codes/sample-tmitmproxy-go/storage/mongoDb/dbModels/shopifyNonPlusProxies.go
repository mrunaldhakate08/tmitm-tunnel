package dbModels

import (
	"go.mongodb.org/mongo-driver/bson/primitive"
	"time"
)

type ShopifyNonPlusProxy struct {
	ID                 primitive.ObjectID     `bson:"_id,omitempty" json:"id,omitempty"`
	Identifier         string                 `bson:"identifier,omitempty" json:"identifier,omitempty"`
	OrganizationDomain string                 `bson:"organization_domain,omitempty" json:"organization_domain,omitempty"`
	GroupKey           string                 `bson:"group_key,omitempty" json:"group_key,omitempty"`
	TenantID           primitive.ObjectID     `bson:"tenant_id,omitempty" json:"tenant_id,omitempty"`
	CustomerID         primitive.ObjectID     `bson:"customer_id,omitempty" json:"customer_id,omitempty"`
	AuthenticationID   *primitive.ObjectID    `bson:"authentication_id,omitempty" json:"authentication_id,omitempty"`
	CasbType           string                 `bson:"casb_type,omitempty" json:"casb_type,omitempty"`
	Status             bool                   `bson:"status" json:"status"`
	CreatedAt          time.Time              `bson:"created_at,omitempty" json:"created_at,omitempty"`
	UpdatedAt          time.Time              `bson:"updated_at,omitempty" json:"updated_at,omitempty"`
	Features           ShopifyNonPlusFeatures `bson:"features,omitempty" json:"features,omitempty"`
	Users              []ShopifyNonPlusUser   `bson:"users,omitempty" json:"users,omitempty"`
}

type ShopifyNonPlusFeatures struct {
	SSO        bool `bson:"sso" json:"sso"`
	MultiStaff bool `bson:"multi_staff" json:"multi_staff"`
	Casb       bool `bson:"casb" json:"casb"`
}

type ShopifyNonPlusUser struct {
	Username  string `bson:"username,omitempty" json:"username,omitempty"`
	GroupName string `bson:"group_name,omitempty" json:"group_name,omitempty"`
	Password  string `bson:"password,omitempty" json:"password,omitempty"`
	IvKey     string `bson:"iv_key,omitempty" json:"iv_key,omitempty"`
}
