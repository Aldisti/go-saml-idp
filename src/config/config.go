package config

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
)

type Config struct {
	Http  *http                `json:"http"`
	Certs *certs               `json:"certs"`
	Saml  *saml                `json:"saml"`
	Users []map[string]string `json:"users"`
}

type http struct {
	ViewUrl    string            `json:"viewUrl"`
	Port        int               `json:"port"`
	ContextPath string            `json:"contextPath"`
	Headers     map[string]string `json:"headers"`
}

type certs struct {
	Key  string `json:"key"`
	Cert string `json:"cert"`
}

type saml struct {
	EntityId   string                       `json:"entityId"`
	Expiration int                          `json:"expiration"`
	Indexes    map[string]map[string]string `json:"indexes"`
}

var (
	cfg  *Config = nil
	once sync.Once
)

// Get the configuration object.
func Get() *Config {
	if cfg == nil {
		panic("Error: missing configuration")
	}
	return cfg
}

// Get the Assertion Consumer Service given the Service Provider
// entity id and an index.
func (c *Config) GetAcs(entityId, index string) (string, error) {
	indexes, ok := c.Saml.Indexes[entityId]
	if !ok {
		return "", fmt.Errorf("Entity not found: %s", entityId)
	}
	acs, ok := indexes[index]
	if !ok {
		return "", fmt.Errorf("Index %s not found for entity %s", index, entityId)
	}
	return acs, nil
}

// Get a random user from the configured ones.
func (c *Config) GetUser() map[string]string {
	return c.Users[rand.IntN(len(c.Users))]
}

// Loads a configuration file given its path.
func Load(path string) {
	once.Do(func() {
		file, err := os.Open(path)
		if err != nil {
			panic(fmt.Sprintf("Failed to open config file: %v", err))
		}
		defer file.Close()

		decoder := json.NewDecoder(file)
		cfg = &Config{}
		if err := decoder.Decode(cfg); err != nil {
			panic(fmt.Sprintf("Failed to parse config: %v", err))
		}
		if err := validate(cfg); err != nil {
			panic(fmt.Errorf("Invalid configuration at %s because: %s", path, err.Error()))
		}
	})
}

/*
 * Private functions
 */

// Used to validate a configuration.
func validate(cfg *Config) error {
	{ // Validate Config.Http
		http := cfg.Http

		if http.Port < 0 {
			return fmt.Errorf("Invalid port: http.port: %d", http.Port)
		} else if http.Port == 0 {
			http.Port = 8080
		}
		http.ContextPath = strings.Trim(http.ContextPath, "/")
		if http.ContextPath != "" {
			http.ContextPath = "/" + http.ContextPath
		}
		if http.ViewUrl == "" {
			http.ViewUrl = "http://localhost:" + strconv.Itoa(http.Port)
		}
		if !strings.HasSuffix(http.ViewUrl, http.ContextPath) {
			http.ViewUrl += http.ContextPath
		}
		for name, value := range http.Headers {
			if name == "" {
				return fmt.Errorf("Empty header name: http.headers")
			}
			if value == "" {
				return fmt.Errorf("Empty header value: http.headers.%s", name)
			}
		}
	}
	{ // Validate Config.Certs
		certs := cfg.Certs

		if certs.Key == "" {
			return fmt.Errorf("Missing path: certs.key")
		}
		if certs.Cert == "" {
			return fmt.Errorf("Missing path: certs.cert")
		}
	}
	{ // Validate: Config.Saml
		saml := cfg.Saml

		if saml.EntityId == "" {
			return fmt.Errorf("Missing value: saml.entityId")
		}
		if saml.Expiration < 0 {
			return fmt.Errorf("Invalid response expiration (minutes): saml.expiration")
		} else if saml.Expiration == 0 {
			saml.Expiration = 15
		}
		if len(saml.Indexes) == 0 {
			return fmt.Errorf("Empty indexes: saml.indexes")
		}
		for entityId, indexes := range saml.Indexes {
			if len(indexes) == 0 {
				return fmt.Errorf("Empty sp indexes: saml.indexes.%s", entityId)
			}
			for index, url := range indexes {
				if index == "" {
					return fmt.Errorf("Empty index: saml.indexes.%s", entityId)
				}
				if _, err := strconv.Atoi(index); err != nil {
					return fmt.Errorf("Invalid index: saml.indexes.%s.%s", entityId, index)
				}
				if url == "" {
					return fmt.Errorf("Empty index value: saml.indexes.%s.%s", entityId, index)
				}
			}
		}
	}
	{ // Validate: Config.Users
		users := cfg.Users

		if len(users) == 0 {
			return fmt.Errorf("Empty users list: users")
		}
		for i, user := range users {
			if len(user) == 0 {
				return fmt.Errorf("Empty user: users.%d", i)
			}
		}
	}
	return nil
}
