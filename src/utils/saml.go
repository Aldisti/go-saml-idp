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

const CLOCK_SKEW = 2 // in milliseconds

var users []map[string]string
var usersLen int

func SetupUsers() {
	users = config.Get().Users
	usersLen = len(config.Get().Users)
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

	return Encode(responseXML), destination, nil
}

func parseRequest(encodedRequest []byte) (*saml.AuthnRequest, error) {
	decodedRequest, err := Decode(encodedRequest)
	if err != nil {
		return nil, fmt.Errorf("Failed to decode request: %w", err)
	}
	var request saml.AuthnRequest
	if err := xml.Unmarshal(decodedRequest, &request); err != nil {
		return nil, fmt.Errorf("Failed to unmarshall request: %w", err)
	}
	return &request, nil
}

// This function is the heart of the Response building logic,
// creates, signs and then marshals the Assertion and Response.
func buildResponse(request *saml.AuthnRequest) ([]byte, string, error) {
	destination, err := getDestination(request)
	if err != nil {
		return nil, "", err
	}

	response := getResponse(request, destination)
	assertion := getAssertion(request, destination)

	signedAssertion, err := certs.SignAssertion(assertion.Root())
	if err != nil {
		return nil, "", fmt.Errorf("Failed to sign assertion: %w", err)
	}

	assertion.Root().AddChild(lastChild(signedAssertion))
	response.Root().AddChild(assertion.Root())

	signedResponse, err := certs.SignResponse(response)
	if err != nil {
		return nil, "", fmt.Errorf("Failed to sign response: %w", err)
	}

	response.Root().AddChild(lastChild(signedResponse))

	responseXml, err := response.WriteToBytes()
	if err != nil {
		return nil, "", fmt.Errorf("Failed to marshal response: %w", err)
	}

	return responseXml, destination, nil
}

func getResponse(request *saml.AuthnRequest, destination string) *etree.Document {
	cfg := config.Get()
	responseID := "_" + uuid.NewString()
	issueInstant := request.IssueInstant.Add(time.Duration(CLOCK_SKEW) * time.Millisecond)

	// Build the complete response XML
	responseDoc := etree.NewDocument()

	response := responseDoc.CreateElement("samlp:Response")
	response.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	response.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	response.CreateAttr("ID", responseID)
	response.CreateAttr("Version", "2.0")
	response.CreateAttr("IssueInstant", issueInstant.Format(TIME_FORMAT))
	response.CreateAttr("Destination", destination)
	response.CreateAttr("InResponseTo", request.ID)

	// Issuer
	issuer := response.CreateElement("saml:Issuer")
	issuer.CreateAttr("Format", "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")
	issuer.SetText(cfg.Saml.EntityId)

	// Status
	status := response.CreateElement("samlp:Status")
	statusCode := status.CreateElement("samlp:StatusCode")
	statusCode.CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

	return responseDoc
}

func getAssertion(request *saml.AuthnRequest, destination string) *etree.Document {
	cfg := config.Get()

	responseId := "_" + uuid.NewString()
	now := request.IssueInstant.Add(time.Duration(CLOCK_SKEW) * time.Millisecond)
	issueInstant := now.Format(TIME_FORMAT)
	notBefore := now.Add(time.Duration(CLOCK_SKEW) * time.Millisecond).Format(TIME_FORMAT)
	notAfter := now.Add(time.Duration(cfg.Saml.Expiration) * time.Minute).Format(TIME_FORMAT)
	user, userId := getRandUser()

	assertionDoc := etree.NewDocument()

	// Assertion
	assertion := assertionDoc.CreateElement("saml:Assertion")
	assertion.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	assertion.CreateAttr("ID", responseId)
	assertion.CreateAttr("Version", "2.0")
	assertion.CreateAttr("IssueInstant", issueInstant)
	assertion.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
	assertion.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")

	// Issuer
	assertionIssuer := assertion.CreateElement("saml:Issuer")
	assertionIssuer.CreateAttr("Format", "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")
	assertionIssuer.SetText(cfg.Saml.EntityId)

	// Subject
	subject := assertion.CreateElement("saml:Subject")
	nameID := subject.CreateElement("saml:NameID")
	nameID.CreateAttr("Format", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient")
	nameID.CreateAttr("NameQualifier", cfg.Saml.EntityId)
	nameID.SetText(userId)

	// Subject Confirmation
	subjectConfirmation := subject.CreateElement("saml:SubjectConfirmation")
	subjectConfirmation.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	subjectConfirmationData := subjectConfirmation.CreateElement("saml:SubjectConfirmationData")
	subjectConfirmationData.CreateAttr("InResponseTo", request.ID)
	subjectConfirmationData.CreateAttr("NotBefore", notBefore)
	subjectConfirmationData.CreateAttr("NotOnOrAfter", notAfter)
	subjectConfirmationData.CreateAttr("Recipient", destination)

	// Conditions
	conditions := assertion.CreateElement("saml:Conditions")
	conditions.CreateAttr("NotBefore", notBefore)
	conditions.CreateAttr("NotOnOrAfter", notAfter)
	audienceRestriction := conditions.CreateElement("saml:AudienceRestriction")
	audience := audienceRestriction.CreateElement("saml:Audience")
	audience.SetText(request.Issuer.Value)

	// AuthnStatements
	authnStatement := assertion.CreateElement("saml:AuthnStatement")
	authnStatement.CreateAttr("AuthnInstant", issueInstant)
	authnStatement.CreateAttr("SessionIndex", uuid.NewString())
	authnContext := authnStatement.CreateElement("saml:AuthnContext")
	authnContextClassRef := authnContext.CreateElement("saml:AuthnContextClassRef")
	authnContextClassRef.SetText("https://www.spid.gov.it/SpidL2")

	// AttributeStatements
	attributeStatement := assertion.CreateElement("saml:AttributeStatement")
	for name, value := range user {
		attribute := attributeStatement.CreateElement("saml:Attribute")
		attribute.CreateAttr("Name", name)
		attribute.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic")

		attributeValue := attribute.CreateElement("saml:AttributeValue")
		attributeValue.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
		attributeValue.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
		attributeValue.CreateAttr("xsi:type", "xs:string")
		attributeValue.SetText(value)
	}

	return assertionDoc
}

// Retrieve the last child of an element.
// WARNING: this function is not safe.
func lastChild(elem *etree.Element) *etree.Element {
	return elem.ChildElements()[len(elem.ChildElements()) - 1]
}

// Retrieve a random user from the Configuration.
func getRandUser() (map[string]string, string) {
	user := users[rand.IntN(usersLen)]
	return user, user["spidCode"]
}

// Given a SAML Request returns the desired Destination URI.
// Returns error only when the SP used an index unkown to the IdP.
func getDestination(request *saml.AuthnRequest) (string, error) {
	if request.AssertionConsumerServiceURL != "" {
		return request.AssertionConsumerServiceURL, nil
	} else {
		return config.Get().GetAcs(request.Issuer.Value, request.AssertionConsumerServiceIndex)
	}
}

// Decode decodes from base64 a slice of bytes.
// Used to Decode an incoming request so it can be unmarhalled.
func Decode(encoded []byte) ([]byte, error) {
	decodedLen := b64.StdEncoding.DecodedLen(len(encoded))
	decoded := make([]byte, decodedLen)
	if _, err := b64.StdEncoding.Decode(decoded, encoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

// Encode encodes into base64 a slice of bytes.
// Used to Encode a marshalled response.
func Encode(plain []byte) []byte {
	encoded := make([]byte, b64.StdEncoding.EncodedLen(len(plain)))
	b64.StdEncoding.Encode(encoded, plain)
	return encoded
}
