package restrictionHandlerDto

type SessionData struct {
	SessionAvailable bool
	GatToken         string
}

type GetGATTokenAndSessionDetailsParams struct {
	CasbApp    string
	GroupId    string
	TenantId   string
	SessionKey string
	UserKey    string
}
