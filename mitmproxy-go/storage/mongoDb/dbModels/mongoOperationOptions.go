package dbModels

import (
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Configuration options for the generic FindOneAndUpdate operation
type MongoFindOneAndUpdateGenericOptions struct {
	Projection     bson.M                  // Fields to include/exclude in the returned document
	ArrayFilters   []interface{}           // Array filters for nested array updates
	ReturnDocument *options.ReturnDocument // Whether to return document before or after update
	Upsert         *bool                   // Whether to insert document if not found
	UpdateFilter   *bson.M                 // Alternative filter for update operation (if different from find filter)
}
