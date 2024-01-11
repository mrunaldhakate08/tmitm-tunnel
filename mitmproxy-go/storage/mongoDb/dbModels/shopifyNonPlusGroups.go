package dbModels

import (
	"go.mongodb.org/mongo-driver/bson/primitive"
	"time"
)

type ShopifyNonPlusGroup struct {
	ID                       primitive.ObjectID `bson:"_id,omitempty" json:"id,omitempty"`
	Identifier               string             `bson:"identifier" json:"identifier"`
	Description              string             `bson:"description,omitempty" json:"description,omitempty"`
	TenantID                 primitive.ObjectID `bson:"tenant_id,omitempty" json:"tenant_id,omitempty"`
	PolicyID                 primitive.ObjectID `bson:"policy_id,omitempty" json:"policy_id,omitempty"`
	AppAllowedList           []string           `bson:"app_allowed_list,omitempty" json:"app_allowed_list,omitempty"`
	AppBlockedList           []string           `bson:"app_blocked_list,omitempty" json:"app_blocked_list,omitempty"`
	AppRestrictionList       []string           `bson:"app_restriction_list,omitempty" json:"app_restriction_list,omitempty"`
	AppCustomRestrictionList interface{}        `bson:"app_custom_restriction_list,omitempty" json:"app_custom_restriction_list,omitempty"`
	Status                   bool               `bson:"status" json:"status"`
	CreatedAt                time.Time          `bson:"created_at,omitempty" json:"created_at,omitempty"`
	UpdatedAt                time.Time          `bson:"updated_at,omitempty" json:"updated_at,omitempty"`
}
