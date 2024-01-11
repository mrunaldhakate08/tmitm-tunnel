package shopify

import (
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"
)

func InjectMultiStaffCredentials(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	fmt.Println("jwtToken.Email : ", jwtToken.Email)
	groupEmail, groupPassword := GetGroupCredentials(jwtToken)

	fmt.Println("groupEmail: ", groupEmail)
	fmt.Println("groupPassword: ", groupPassword)
	updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "account[email]", groupEmail)
	if update {
		flow.Request.Body = []byte(updatedValue)
	}
	updatedValue, update = utility.UpdateQueryParam(string(flow.Request.Body), "account[password]", groupPassword)
	if update {
		flow.Request.Body = []byte(updatedValue)
	}
}

func GetGroupCredentials(jwtToken *jwtOperations.ProxyToken) (string, string) {

	var err error
	groupPassword := ""
	groupEmail := ""

	groupId, err := primitive.ObjectIDFromHex(jwtToken.GroupId)
	if err != nil {
		fmt.Println("err in GroupId : ", err)
	}
	groupData := mongoDbQueries.MongoFindOne("shopifynonplusgroups", bson.M{"_id": groupId})
	groupDataJson := utility.ConvertToShopifyNonPlusGroupsStruct(groupData)

	fmt.Println("groupDataJson.Identifier: ", groupDataJson.Identifier)
	appId, err := primitive.ObjectIDFromHex(jwtToken.ApplicationId)
	if err != nil {
		fmt.Println("err in AppID : ", err)
	}
	fmt.Println("appId: ", appId)

	data := mongoDbQueries.MongoFindOne("shopifynonplusproxies", bson.M{"_id": appId})
	fmt.Println("data : ", data)

	dataJson := utility.ConvertToShopifyNonPlusProxiesStruct(data)
	fmt.Println("dataJson: ", jwtToken.Email)

	customerData := mongoDbQueries.MongoFindOne("customers", bson.M{"_id": dataJson.CustomerID})
	customerDataJson := utility.ConvertToCustomerStruct(customerData)
	customersArr := dataJson.Users

	// mongoDb: Create a seprate collection for users and backlink data to application data and get the specific users.
	for i := 0; i < len(customersArr); i++ {
		if customersArr[i].GroupName == groupDataJson.Identifier {
			groupEmail = customersArr[i].Username
			groupPassword, err = cipher_suite.DecryptAES([]byte(customerDataJson.APIKey), customersArr[i].Password, []byte(customersArr[i].IvKey))
			if err != nil {
				groupPassword = ""
			}
		}
	}

	return groupEmail, groupPassword
}
