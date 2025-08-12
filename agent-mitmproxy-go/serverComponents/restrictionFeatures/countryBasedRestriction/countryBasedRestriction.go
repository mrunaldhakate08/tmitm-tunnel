package countryBasedRestriction

import (
	"agent-mitmproxy-go/envConfig"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"strings"
)

type LocationRestriction struct {
	HostName  string
	APIKey    string
	QueryKey  string
	IPAddress string
}

type LocationData struct {
	City       string `json:"city"`
	Continent  string `json:"continent"`
	Country    string `json:"country"`
	IsProxy    bool   `json:"proxy"`
	Query      string `json:"query"`
	RegionName string `json:"regionName"`
	Status     string `json:"status"`
}

func Restriction(ipAddress string) *LocationRestriction {
	return &LocationRestriction{
		HostName:  "pro.ip-api.com",
		APIKey:    envConfig.RetrieveAuthConfig().IpProApiKey,
		QueryKey:  envConfig.RetrieveAuthConfig().IpProApiQueryKey,
		IPAddress: ipAddress,
	}
}

var LocationListSession = make(map[string]string)

func (locationRestrictionConfig *LocationRestriction) GetLocation() ([]byte, error) {
	url := fmt.Sprintf("http://%s/json/%s?key=%s&fields=%s", locationRestrictionConfig.HostName, locationRestrictionConfig.IPAddress, locationRestrictionConfig.APIKey, locationRestrictionConfig.QueryKey)

	response, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	body, err := ioutil.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}

	return body, nil
}

func EvaluateRestriction(ipAddress string, locations []string, accessControl bool, uuid string, rcuid string) (bool, string) {
	var userLocation string
	remoteAddr := strings.Split(ipAddress, ":")[0]

	if value, exists := LocationListSession[remoteAddr]; exists {
		userLocation = value
	} else {
		locationRestriction := Restriction(remoteAddr)
		locationData, err := locationRestriction.GetLocation()
		if err != nil {
			fmt.Println("Error retrieving location:", err)
			return false, "ERROR_IN_LOCATION_RETRIEVAL"
		}

		var locationDataJson LocationData
		err = json.Unmarshal(locationData, &locationDataJson)
		if err != nil {
			fmt.Println("Error decoding JSON:", err)
			return false, "ERROR_IN_LOCATION_RETRIEVAL"
		}
		userLocation = locationDataJson.Country
		LocationListSession[remoteAddr] = userLocation
	}

	for i := 0; i < len(locations); i++ {
		if locations[i] == userLocation {
			return accessControl, userLocation
		}
	}

	return !accessControl, userLocation
}
