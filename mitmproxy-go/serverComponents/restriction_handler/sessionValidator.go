package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/envConfig"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
)

func validateCasbSession(parsedToken *jwtOperations.ProxyToken) bool {
	// Session By-Pass key for development purpouse
	if parsedToken.AuthKey == "4c73c8be28f92ac42e4f0af4ac69fcf383484b57" || envConfig.RetrieveServerConfig().BypassDatabaseSessionCheck {
		return true
	}

	switch parsedToken.CasbApplication {

	case "shopify":
		{
			var shopifyColletionName string
			switch parsedToken.AppType.AppName {
			case "shopify_non_plus":
				{
					shopifyColletionName = "shopifynonplussessions"
				}
			// Need to fix this on proxy end in sync keeping it this way so it won't affect non-plus flow
			case "shopify_plus":
				{
					shopifyColletionName = "shopifyplussessions"
				}

			}
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}
			data, _ := mongoDbQueries.MongoFindOneWithProjection(shopifyColletionName, filter, bson.M{"users.$": 1})
			return data != nil
		}
	case "shopify_plus":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}
			data, _ := mongoDbQueries.MongoFindOneWithProjection("shopifyplussessions", filter, bson.M{"users.$": 1})
			return data != nil
		}
	case "office365":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}

			data, _ := mongoDbQueries.MongoFindOneWithProjection("office365sessions", filter, bson.M{"users.$": 1})
			return data != nil
		}
	case "google":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}
			data, _ := mongoDbQueries.MongoFindOneWithProjection("googlesessions", filter, bson.M{"users.$": 1})
			return data != nil
		}
	case "atlassian":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}
			data, _ := mongoDbQueries.MongoFindOneWithProjection("atlassiansessions", filter, bson.M{"users.$": 1})
			return data != nil
		}
	case "slack":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}
			data, _ := mongoDbQueries.MongoFindOneWithProjection("slacksessions", filter, bson.M{"users.$": 1})
			return data != nil
		}
	case "github":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			filter := bson.M{
				"group_id": groupId,
				"key":      parsedToken.AuthKey,
				"users": bson.M{
					"$elemMatch": bson.M{
						"uuid_key": parsedToken.UserKey,
					},
				},
			}
			data, _ := mongoDbQueries.MongoFindOneWithProjection("githubsessions", filter, bson.M{"users.$": 1})
			return data != nil
		}
	default:
		return false
	}
}
