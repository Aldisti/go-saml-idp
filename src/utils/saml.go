package utils

import (
	b64 "encoding/base64"
	"encoding/xml"
	"fmt"
	"math/rand/v2"
	"net/url"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/google/uuid"

	"github.com/aldisti/go-saml-idp/config"
	"github.com/aldisti/go-saml-idp/utils/certs"
)

const TIME_FORMAT = "2006-01-02T15:04:05.000Z"

var users [][]saml.Attribute
var userIds []string

func SetupUsers() {
	var i, j int

	i = 0
	users = make([][]saml.Attribute, len(config.Get().Users))
	userIds = make([]string, len(config.Get().Users))
	for _, user := range config.Get().Users {
		j = 0
		attributes := make([]saml.Attribute, len(user))
		for name, value := range user {
			attributes[j] = saml.Attribute{
				Name:       name,
				NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
				Values:     []saml.AttributeValue{{Value: value}},
			}
			j++
		}
		users[i] = attributes
		userIds[i] = user["spidCode"]
		i++
	}
}

func CreateIdentityProvider() (*saml.IdentityProvider, error) {
	cfg := config.Get()

	idpURL, err := url.Parse(cfg.Http.ViewUrl + "/sso")
	if err != nil {
		return nil, fmt.Errorf("Invalid SSO URL: %w", err)
	}
	entityId, err := url.Parse(cfg.Saml.EntityId)
	if err != nil {
		return nil, fmt.Errorf("Invalid SSO EntityId: %w", err)
	}

	duration, _ := time.ParseDuration("8760h")

	return &saml.IdentityProvider{
		Key:           certs.Get().PrivateKey,
		Certificate:   certs.Get().Certificate,
		MetadataURL:   *entityId,
		SSOURL:        *idpURL,
		ValidDuration: &duration,
	}, nil
}

func HandleRequest(encodedRequest []byte) ([]byte, string, error) {
	request, err := parseRequest(encodedRequest)
	if err != nil {
		return nil, "", err
	}
	responseXML, destination, err := buildResponse(request)
	if err != nil {
		return nil, "", err
	}

	return encode(responseXML), destination, nil
}

func parseRequest(encodedRequest []byte) (*saml.AuthnRequest, error) {
	decodedRequest, err := decode(encodedRequest)
	if err != nil {
		return nil, fmt.Errorf("Failed to decode request: %w", err)
	}
	var request saml.AuthnRequest
	if err := xml.Unmarshal(decodedRequest, &request); err != nil {
		return nil, fmt.Errorf("Failed to unmarshall request: %w", err)
	}
	return &request, nil
}

func buildResponse(request *saml.AuthnRequest) ([]byte, string, error) {
	destination, err := getDestination(request)
	if err != nil {
		return nil, "", err
	}

	assertion := getAssertion(request, destination)

	signedAssertion, err := certs.SignAssertion(assertion)
	if err != nil {
		return nil, "", fmt.Errorf("Failed to sign assertion: %w", err)
	}

	response, err := getResponse(request, signedAssertion, destination)
	if err != nil {
		return nil, "", fmt.Errorf("Failed to build response: %w", err)
	}

	signedResponseXML, err := certs.SignResponse(response)
	if err != nil {
		return nil, "", fmt.Errorf("Failed to sign response: %w", err)
	}

	return signedResponseXML, destination, nil
}

func getResponse(request *saml.AuthnRequest, signedAssertion *etree.Element, destination string) (*etree.Document, error) {
	cfg := config.Get()
	responseID := "_" + uuid.NewString()
	issueInstant := time.Now().UTC().Format(TIME_FORMAT)

	// Build the complete response XML
	responseDoc := etree.NewDocument()
	responseDoc.CreateProcInst("xml", `version="1.0" encoding="UTF-8"`)

	response := responseDoc.CreateElement("samlp:Response")
	response.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	response.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	response.CreateAttr("ID", responseID)
	response.CreateAttr("Version", "2.0")
	response.CreateAttr("IssueInstant", issueInstant)
	response.CreateAttr("Destination", destination)
	response.CreateAttr("InResponseTo", request.ID)

	// Add Issuer
	issuer := response.CreateElement("saml:Issuer")
	issuer.CreateAttr("Format", "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")
	issuer.SetText(cfg.Saml.EntityId)

	// Add Status
	status := response.CreateElement("samlp:Status")
	statusCode := status.CreateElement("samlp:StatusCode")
	statusCode.CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

	// Add the signed assertion - recursively copy all attributes including namespaces
	response.AddChild(copyElementWithNamespaces(signedAssertion))

	return responseDoc, nil
}

// copyElementWithNamespaces recursively copies an element and all its children,
// preserving all attributes including namespace declarations
func copyElementWithNamespaces(src *etree.Element) *etree.Element {
	dst := etree.NewElement(src.Tag)

	// Copy all attributes (including namespace declarations)
	for _, attr := range src.Attr {
		dst.CreateAttr(attr.Key, attr.Value)
	}

	// Copy all child tokens (elements, text, etc.) in order
	for _, child := range src.Child {
		switch v := child.(type) {
		case *etree.Element:
			// Recursively copy child elements
			dst.AddChild(copyElementWithNamespaces(v))
		case *etree.CharData:
			// Copy text/character data
			dst.Child = append(dst.Child, &etree.CharData{
				Data: v.Data,
			})
		}
	}

	return dst
}

func getAssertion(request *saml.AuthnRequest, destination string) *saml.Assertion {
	cfg := config.Get()

	responseId := uuid.NewString()

	issueInstant := time.Now().UTC()
	notAfter := issueInstant.Add(time.Duration(cfg.Saml.Expiration) * time.Minute)

	user, userId := getRandUser()

	return &saml.Assertion{
		ID:           responseId,
		Version:      "2.0",
		IssueInstant: issueInstant,
		Issuer: saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  cfg.Saml.EntityId,
		},
		Subject: &saml.Subject{
			NameID: &saml.NameID{
				Format:        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
				NameQualifier: cfg.Saml.EntityId,
				Value:         userId,
			},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					InResponseTo: request.ID,
					NotBefore:    issueInstant,
					NotOnOrAfter: notAfter,
					Recipient:    destination,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore:    issueInstant,
			NotOnOrAfter: notAfter,
			AudienceRestrictions: []saml.AudienceRestriction{{
				Audience: saml.Audience{Value: request.Issuer.Value},
			}},
		},
		AuthnStatements: []saml.AuthnStatement{{
			AuthnInstant: issueInstant,
			SessionIndex: uuid.NewString(),
			AuthnContext: saml.AuthnContext{
				AuthnContextClassRef: &saml.AuthnContextClassRef{
					Value: "https://www.spid.gov.it/SpidL2",
				},
			},
		}},
		AttributeStatements: []saml.AttributeStatement{{
			Attributes: user,
		}},
	}
}

func getRandUser() ([]saml.Attribute, string) {
	index := rand.IntN(len(users))
	return users[index], userIds[index]
}

func getDestination(request *saml.AuthnRequest) (string, error) {
	if request.AssertionConsumerServiceURL != "" {
		return request.AssertionConsumerServiceURL, nil
	} else {
		return config.Get().GetAcs(request.Issuer.Value, request.AssertionConsumerServiceIndex)
	}
}

// decode decodes from base64 a slice of bytes.
// Used to decode an incoming request so it can be unmarhalled.
func decode(encoded []byte) ([]byte, error) {
	decodedLen := b64.StdEncoding.DecodedLen(len(encoded))
	decoded := make([]byte, decodedLen)
	if _, err := b64.StdEncoding.Decode(decoded, encoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

// encode encodes into base64 a slice of bytes.
// Used to encode a marshalled response.
func encode(plain []byte) []byte {
	encoded := make([]byte, b64.StdEncoding.EncodedLen(len(plain)))
	b64.StdEncoding.Encode(encoded, plain)
	return encoded
}
