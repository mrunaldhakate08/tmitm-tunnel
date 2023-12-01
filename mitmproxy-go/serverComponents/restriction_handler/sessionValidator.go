package restrictionHandler

import (
	"go.mongodb.org/mongo-driver/bson"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"
)

func validateCasbSession(parsedToken *jwtOperations.ProxyToken) bool {
	switch parsedToken.CasbApplication {

	case "shopify":
		{
			groupId := utility.ConvertStringToObjectId(parsedToken.GroupId)
			data := mongoDbQueries.MongoFindOne("shopifysessions", bson.M{"group_id": groupId, "key": parsedToken.AuthKey})
			return data != nil
		}
	case "o365":
		{
			return false

		}
	case "atlassian":
		{
			return false

		}
	default:
		return false
	}
}
