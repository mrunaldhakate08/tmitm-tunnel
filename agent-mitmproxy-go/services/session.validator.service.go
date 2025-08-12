package services

import (
	"sync"
	"time"
)

type UserSessionData struct {
	Gat          string                `json:"gat"`
	IsSession    bool                  `json:"session"`
	FetchDetails *TokenRetrievalObject `json:"fetchDetails,omitempty"`
}

// Session stores session-related information
type Session struct {
	LastAccessed time.Time
	Data         UserSessionData
}

// SessionStore is a thread-safe map to store sessions
var (
	sessionStore = make(map[string]*Session)
	sessionMutex sync.RWMutex
)

// InitSessionManager starts the session cleanup and update routine
func InitSessionManager() {
	ticker := time.NewTicker(1 * time.Second)
	go func() {
		for range ticker.C {
			updateSessions()
		}
	}()
}

// updateSessions updates session data and removes expired sessions
func updateSessions() {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	currentTime := time.Now()
	for key, session := range sessionStore {
		// Remove sessions that haven't been accessed in the last hour
		if currentTime.Sub(session.LastAccessed) > time.Hour {
			delete(sessionStore, key)
		} else {
			if session.Data.FetchDetails != nil {
				data := RetriveGatTokenFromCentralizedStore(session.Data.FetchDetails)
				SetSession(key, UserSessionData{
					Gat:       data.Gat,
					IsSession: data.Status,
				})
			} else {
				delete(sessionStore, key)
			}
		}
	}
}

// GetSession retrieves a session by ID
func GetSession(id string) *Session {
	sessionMutex.RLock()
	defer sessionMutex.RUnlock()

	if session, exists := sessionStore[id]; exists {
		session.LastAccessed = time.Now()
		return session
	}
	return nil
}

// SetSession stores a new session with id and data
func SetSession(id string, data UserSessionData) {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	sessionStore[id] = &Session{
		LastAccessed: time.Now(),
		Data:         data,
	}
}
