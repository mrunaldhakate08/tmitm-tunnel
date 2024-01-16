package mongoDbQueries

import (
	"context"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/storage/mongoDb/connection"
)

var CustomerCollection mongo.Collection

// MongoFindOne : This is a general function in which you can pass the collection name and filter value(the fields on which you want to check) and make mongo find one query. It will return data in bson.M format so you have to typecast the returned data.
func MongoFindOne(collection string, filter bson.M) bson.M {

	fmt.Println("collection : ", collection, "     filter:", filter)
	// Access the collection
	collectionConnection := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collection)

	// Describe Return Type
	var result bson.M

	err := collectionConnection.FindOne(context.TODO(), filter).Decode(&result)
	if err != nil {
		fmt.Println("err in db query : ", err)
		return nil
	}
	return result
}

// MongoFind : This is a general function in which you can pass the collection name it will return all collections data in bson.M format so you have to typecast the returned data.
func MongoFind(collection string, filter bson.M) []bson.M {
	// Access the collection
	collectionClient := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collection)

	// Query the collection and retrieve data
	cursor, err := collectionClient.Find(context.TODO(), filter)
	if err != nil {
		fmt.Println(err)
	}
	defer cursor.Close(context.TODO())

	// Retrieve all documents as JSON
	var result []bson.M
	if err := cursor.All(context.TODO(), &result); err != nil {
		fmt.Println(err)
	}
	return result
}

func MongoFindOneWithProjection(collectionName string, filter bson.M, projection bson.M) (bson.M, error) {
	// Access the collection
	collection := connection.Client.Database(envConfig.RetrieveMongoDbConfig().MongoDbName).Collection(collectionName)

	// Describe return type
	var result bson.M

	// Prepare options with projection
	opts := options.FindOne().SetProjection(projection)

	// Execute the findOne query with projection
	err := collection.FindOne(context.Background(), filter, opts).Decode(&result)
	if err != nil {
		fmt.Println(err)
		return result, nil
	}

	return result, nil
}
