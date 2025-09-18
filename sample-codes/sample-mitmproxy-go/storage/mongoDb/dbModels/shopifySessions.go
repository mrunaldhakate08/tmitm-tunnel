package dbModels

import (
	"go.mongodb.org/mongo-driver/bson/primitive"
	"time"
)

type ShopifySession struct {
	Identifier string             `bson:"identifier" json:"identifier"`
	Key        string             `bson:"key" json:"key"`
	GroupID    primitive.ObjectID `bson:"group_id,omitempty" json:"group_id,omitempty"`
	PolicyID   primitive.ObjectID `bson:"policy_id,omitempty" json:"policy_id,omitempty"`
	CreatedAt  time.Time          `bson:"created_at,omitempty" json:"created_at,omitempty"`
	UpdatedAt  time.Time          `bson:"updated_at,omitempty" json:"updated_at,omitempty"`
}
