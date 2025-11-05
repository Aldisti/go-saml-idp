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

func buildResponse(request *saml.AuthnRequest) ([]byte, string, error) {
	destination, err := getDestination(request)
	if err != nil {
		return nil, "", err
	}

	response := getResponse(request, destination)

	// s, _ := response.WriteToBytes()
	// fmt.Println(string(Encode(s)))

	signedResponse, err := certs.SignResponse(response)
	if err != nil {
		return nil, "", fmt.Errorf("Failed to sign response: %w", err)
	}
	responseSignature := signedResponse.ChildElements()[len(signedResponse.ChildElements()) - 1]
	response.Root().AddChild(responseSignature)

	index, err := certs.FindElementIndexByTag(response.Root(), "Assertion")
	if err != nil {
		fmt.Println(err)
	}

	assertion := response.Root().ChildElements()[index]
	assertion.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")

	responseXml, err := response.WriteToBytes()
	if err != nil {
		return nil, "", fmt.Errorf("Failed to marshal response: %w", err)
	}

	return responseXml, destination, nil
}

func getResponse(request *saml.AuthnRequest, destination string) *etree.Document {
	cfg := config.Get()
	responseID := "_" + uuid.NewString()
	issueInstant := time.Now().UTC().Add(time.Duration(5) * time.Millisecond).Format(TIME_FORMAT)

	// Build the complete response XML
	responseDoc := etree.NewDocument()

	response := responseDoc.CreateElement("samlp:Response")
	response.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	response.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	response.CreateAttr("ID", responseID)
	response.CreateAttr("Version", "2.0")
	response.CreateAttr("IssueInstant", issueInstant)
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

	responseId := "_" + uuid.NewString()
	notAfter := time.Now().UTC().Add(time.Duration(cfg.Saml.Expiration) * time.Minute)
	user, userId := getRandUser()

	// Assertion
	assertion := response.CreateElement("saml:Assertion")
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
	subjectConfirmationData.CreateAttr("NotBefore", issueInstant)
	subjectConfirmationData.CreateAttr("NotOnOrAfter", notAfter.Format(TIME_FORMAT))
	subjectConfirmationData.CreateAttr("Recipient", destination)

	// Conditions
	conditions := assertion.CreateElement("saml:Conditions")
	conditions.CreateAttr("NotBefore", issueInstant)
	conditions.CreateAttr("NotOnOrAfter", notAfter.Format(TIME_FORMAT))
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
	for _, attr := range user {
		attribute := attributeStatement.CreateElement("saml:Attribute")
		attribute.CreateAttr("Name", attr.Name)
		attribute.CreateAttr("NameFormat", attr.NameFormat)
		for _, value := range attr.Values {
			attributeValue := attribute.CreateElement("saml:AttributeValue")
			attributeValue.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
			attributeValue.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
			attributeValue.CreateAttr("xsi:type", "xs:string")
			attributeValue.SetText(value.Value)
		}
	}

	return responseDoc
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
