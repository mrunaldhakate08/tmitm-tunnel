package mongoDbQueries

import (
	"context"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/storage/mongoDb/connection"
	"mitmproxy-go/storage/mongoDb/dbModels"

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

// MongoFindOneAndUpdateGenericWithOptions : Most flexible generic function for atomic find and update operations
func MongoFindOneAndUpdateGenericWithOptions(collectionName string, filter bson.M, update interface{}, opts *dbModels.MongoFindOneAndUpdateGenericOptions, logger *logger.Logger) (bson.M, error) {
	logger.Info("Starting MongoDB Generic FindOneAndUpdate operation")
	logger.Debug("MongoDB Generic FindOneAndUpdate operation details - Db Name: %s, Collection: %s, Filter: %+v, Update: %+v", envConfig.RetrieveMongoDbConfig().MongoDbName, collectionName, filter, update)

	// Access the collection
	collection := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collectionName)

	// Configure FindOneAndUpdate options
	mongoOpts := options.FindOneAndUpdate()

	// Set projection if provided
	if opts.Projection != nil {
		mongoOpts.SetProjection(opts.Projection)
		logger.Debug("Projection applied: %+v", opts.Projection)
	}

	// Set array filters if provided
	if opts.ArrayFilters != nil && len(opts.ArrayFilters) > 0 {
		mongoOpts.SetArrayFilters(options.ArrayFilters{Filters: opts.ArrayFilters})
		logger.Debug("Array filters applied: %+v", opts.ArrayFilters)
	}

	// Set return document option (default to Before for backward compatibility)
	returnDoc := options.Before
	if opts.ReturnDocument != nil {
		returnDoc = *opts.ReturnDocument
	}
	mongoOpts.SetReturnDocument(returnDoc)

	// Set upsert option if provided
	if opts.Upsert != nil {
		mongoOpts.SetUpsert(*opts.Upsert)
		logger.Debug("Upsert option set to: %v", *opts.Upsert)
	}

	// Use alternative update filter if provided, otherwise use the same filter
	updateFilter := filter
	if opts.UpdateFilter != nil {
		updateFilter = *opts.UpdateFilter
		logger.Debug("Using alternative update filter: %+v", updateFilter)
	}

	logger.Debug("Executing atomic FindOneAndUpdate operation")

	var result bson.M
	err := collection.FindOneAndUpdate(context.Background(), updateFilter, update, mongoOpts).Decode(&result)
	if err != nil {
		logger.Error("MongoDB Generic FindOneAndUpdate operation failed - Error: %s", err)
		return result, err
	}

	logger.Info("MongoDB Generic FindOneAndUpdate operation completed successfully")
	return result, nil
}
