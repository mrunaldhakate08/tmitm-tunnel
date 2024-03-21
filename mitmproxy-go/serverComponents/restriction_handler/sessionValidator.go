package restrictionHandler

import (
	"fmt"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
)

func validateCasbSession(parsedToken *jwtOperations.ProxyToken) bool {
	fmt.Println("parsedToken.CasbApplication: ", parsedToken.CasbApplication)

	// Session By-Pass key for development purpouse
	if parsedToken.AuthKey == "4c73c8be28f92ac42e4f0af4ac69fcf383484b57" {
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
			case "shopify_plus":
				{
					shopifyColletionName = "shopifyplussessions"
				}

			}
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			data := mongoDbQueries.MongoFindOne(shopifyColletionName, bson.M{"group_id": groupId, "key": parsedToken.AuthKey})
			return data != nil
		}
	case "office365":
		{
			return true

		}
	case "atlassian":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			data := mongoDbQueries.MongoFindOne("atlassiansessions", bson.M{"group_id": groupId, "key": parsedToken.AuthKey})
			fmt.Println(data)
			return data != nil
		}
	default:
		return false
	}
}
