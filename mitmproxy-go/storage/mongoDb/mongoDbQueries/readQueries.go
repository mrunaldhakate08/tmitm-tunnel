package mongoDbQueries

import (
	"context"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/storage/mongoDb/connection"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

var CustomerCollection mongo.Collection

// MongoFindOne : This is a general function in which you can pass the collection name and filter value(the fields on which you want to check) and make mongo find one query. It will return data in bson.M format so you have to typecast the returned data.
func MongoFindOne(collection string, filter bson.M, logger *logger.Logger) bson.M {
	logger.Info("Starting MongoDB FindOne operation")
	logger.Debug("MongoDB FindOne operation details - Collection: %s, Filter: %+v", collection, filter)

	// Access the collection
	collectionConnection := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collection)
	logger.Debug("Database connection established - Database: %s", envConfig.RetrieveMongoDbConfig().MongoDbName)

	// Describe Return Type
	var result bson.M

	logger.Debug("Executing MongoDB FindOne query")
	err := collectionConnection.FindOne(context.TODO(), filter).Decode(&result)
	if err != nil {
		logger.Error("MongoDB FindOne operation failed - Error: %s", err)
		return nil
	}

	logger.Info("MongoDB FindOne operation completed successfully")

	return result
}

// MongoFind : This is a general function in which you can pass the collection name it will return all collections data in bson.M format so you have to typecast the returned data.
func MongoFind(collection string, filter bson.M) []bson.M {
	logger.Info("Starting MongoDB Find operation")
	logger.Debug("MongoDB Find operation details - Collection: %s, Filter: %+v", collection, filter)

	// Access the collection
	collectionClient := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collection)
	logger.Debug("Database connection established - Database: %s", envConfig.RetrieveMongoDbConfig().MongoDbName)

	// Query the collection and retrieve data
	logger.Debug("Executing MongoDB Find query")
	cursor, err := collectionClient.Find(context.TODO(), filter)
	if err != nil {
		logger.Error("MongoDB Find operation failed - Error: %s", err)
	}
	defer cursor.Close(context.TODO())
	logger.Debug("MongoDB Find cursor created successfully Retreiving all documents from cursor")

	// Retrieve all documents as JSON
	var result []bson.M
	if err := cursor.All(context.TODO(), &result); err != nil {
		logger.Error("Failed to retrieve documents from cursor - Error: %s", err)
	}

	logger.Info("MongoDB Find operation completed successfully")

	return result
}

func MongoFindOneWithProjection(collectionName string, filter bson.M, projection bson.M, logger *logger.Logger) (bson.M, error) {
	logger.Info("Starting MongoDB FindOneWithProjection operation")
	logger.Debug("MongoDB FindOneWithProjection operation details - Collection: %s, Filter: %+v, Projection: %+v", collectionName, filter, projection)

	// Access the collection
	collection := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collectionName)
	logger.Debug("Database connection established - Database: %s", envConfig.RetrieveMongoDbConfig().MongoDbName)

	// Describe return type
	var result bson.M

	// Prepare options with projection
	opts := options.FindOne().SetProjection(projection)
	logger.Debug("FindOne options prepared with projection. Executing the findOne query with projection")

	// Execute the findOne query with projection
	err := collection.FindOne(context.Background(), filter, opts).Decode(&result)
	if err != nil {
		logger.Error("MongoDB FindOneWithProjection operation failed - Error: %s", err)
		return result, err
	}

	logger.Info("MongoDB FindOneWithProjection operation completed successfully")

	return result, nil
}

// MongoFindAndUpdateWithProjection : THis function find a document and update last_validated field if found
func MongoFindAndUpdateWithProjection(collectionName string, filter bson.M, projection bson.M, logger *logger.Logger) (bson.M, error) {
	logger.Info("Starting MongoDB FindAndUpdateWithProjection operation")
	logger.Debug("MongoDB FindAndUpdateWithProjection operation details - Collection: %s, Filter: %+v, Projection: %+v", collectionName, filter, projection)

	// Access the collection
	collection := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collectionName)
	logger.Debug("Database connection established - Database: %s", envConfig.RetrieveMongoDbConfig().MongoDbName)

	// First, try to find the document with projection to check if it exists
	var result bson.M
	opts := options.FindOne().SetProjection(projection)
	logger.Debug("FindOne options prepared with projection. Executing the findOne query with projection")

	err := collection.FindOne(context.Background(), filter, opts).Decode(&result)
	if err != nil {
		logger.Error("MongoDB FindAndUpdateWithProjection - Find operation failed - Error: %s", err)
		return result, err
	}

	logger.Info("Document found, proceeding to update last_validated field")

	// Extract user and session keys from the filter for array filters
	userKey := filter["users"].(bson.M)["$elemMatch"].(bson.M)["uuid_key"]
	sessionKey := filter["users"].(bson.M)["$elemMatch"].(bson.M)["sessions"].(bson.M)["$elemMatch"].(bson.M)["session_key"]

	// Create update filter without the nested array matching
	updateFilter := bson.M{
		"group_id": filter["group_id"],
		"key":      filter["key"],
	}

	// Update the last_validated field using array filters (Unix timestamp format)
	update := bson.M{
		"$set": bson.M{
			"users.$[user].sessions.$[session].last_validated": time.Now().Unix(),
		},
	}

	arrayFilters := options.ArrayFilters{
		Filters: []interface{}{
			bson.M{"user.uuid_key": userKey},
			bson.M{"session.session_key": sessionKey},
		},
	}

	updateOpts := options.Update().SetArrayFilters(arrayFilters)
	logger.Debug("Updating last_validated timestamp with array filters")

	_, updateErr := collection.UpdateOne(context.Background(), updateFilter, update, updateOpts)
	if updateErr != nil {
		logger.Error("MongoDB FindAndUpdateWithProjection - Update operation failed - Error: %s", updateErr)
		// Don't return error here, as we found the document successfully
		logger.Info("Session found but last_validated update failed - returning found document")
	} else {
		logger.Debug("Successfully updated last_validated timestamp")
	}

	logger.Info("MongoDB FindAndUpdateWithProjection operation completed successfully")
	return result, nil
}
