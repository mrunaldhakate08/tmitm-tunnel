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

	data, err := mongoDbQueries.MongoFindOneWithProjection("shopifynonplusproxies", bson.M{"_id": appId, "users.group_name": groupDataJson.Identifier}, bson.M{"customer_id": 1, "users.$": 1})
	if err != nil {
		fmt.Println("error Occured while fetching group credentials: ", err)
		return "", ""
	}

	fmt.Println("data : ", data)

	dataJson := utility.ConvertToShopifyNonPlusProxiesStruct(data)
	fmt.Println("dataJson: ", jwtToken.Email)

	customerData := mongoDbQueries.MongoFindOne("customers", bson.M{"_id": dataJson.CustomerID})
	customerDataJson := utility.ConvertToCustomerStruct(customerData)
	customersArr := dataJson.Users

	groupEmail = customersArr[0].Username
	groupPassword, err = cipher_suite.DecryptAES([]byte(customerDataJson.APIKey), customersArr[0].Password, []byte(customersArr[0].IvKey))
	if err != nil {
		groupPassword = ""
	}

	return groupEmail, groupPassword
}
