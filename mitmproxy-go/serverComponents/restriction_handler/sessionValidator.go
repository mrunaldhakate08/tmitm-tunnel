package restrictionHandler

import (
	"mitmproxy-go/envConfig"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
)

func validateCasbSession(parsedToken *jwtOperations.ProxyToken) (bool, bool) {
	// Session By-Pass key for development purpouse
	if parsedToken.AuthKey == "4c73c8be28f92ac42e4f0af4ac69fcf383484b57" || envConfig.RetrieveServerConfig().BypassDatabaseSessionCheck {
		return true, true
	}

	groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
	filter := bson.M{
		"group_id": groupId,
		"key":      parsedToken.AuthKey,
		"users": bson.M{
			"$elemMatch": bson.M{
				"uuid_key": parsedToken.UserKey,
				"sessions": bson.M{
					"$elemMatch": bson.M{
						"session_key": parsedToken.SessionKey,
					},
				},
			},
		},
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
			data, _ := mongoDbQueries.MongoFindOneWithProjection(shopifyColletionName, filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "shopify_plus":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("shopifyplussessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "office365":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("office365sessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "google":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("googlesessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "atlassian":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("atlassiansessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "slack":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("slacksessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "github":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("githubsessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "asana":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("asanasessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "dropbox":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("dropboxsessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "figma":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("figmasessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "valgenesis":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("valgenesissessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "wrike":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("wrikesessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	case "zoho":
		{
			data, _ := mongoDbQueries.MongoFindOneWithProjection("zohosessions", filter, bson.M{"users.sessions.$": 1})
			return data != nil, false
		}
	default:
		return false, false
	}
}
