package dbModels

import (
	"go.mongodb.org/mongo-driver/bson/primitive"
	"time"
)

type Customer struct {
	ID                    primitive.ObjectID `bson:"_id" json:"_id"`
	CustomerID            int32              `bson:"customer_id" json:"customer_id"`
	Email                 string             `bson:"email" json:"email"`
	Password              string             `bson:"password" json:"password"`
	APIKey                string             `bson:"apikey" json:"apikey"`
	Token                 string             `bson:"token" json:"token"`
	CurrentActiveTenantID string             `bson:"current_active_tenant_id" json:"current_active_tenant_id"`
	UsecaseDesc           string             `bson:"usecase_desc" json:"usecase_desc"`
	Referer               string             `bson:"referer" json:"referer"`
	Status                bool               `bson:"status" json:"status"`
	CreatedAt             time.Time          `bson:"created_at" json:"created_at"`
	UpdatedAt             time.Time          `bson:"updated_at" json:"updated_at"`
	CustomerOptions       string             `bson:"customer_options" json:"customer_options"`
}
