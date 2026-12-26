// Command fakeaws stands in for AWS STS and ECS in the demo. It answers the
// few calls the demo makes, logs each one, and changes nothing. The gateway
// runs unmodified and reaches it by AWS's own host names, so it needs a
// certificate: fakeaws makes one at start and shares only the public part.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
)

const account = "123456789012"

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: fakeaws <certificate file to write>")
	}
	cert, err := newCertificate(os.Args[1], "sts.eu-west-1.amazonaws.com", "ecs.eu-west-1.amazonaws.com")
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              ":443",
		Handler:           http.HandlerFunc(answer),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Print("fakeaws ready")
	log.Fatal(server.ListenAndServeTLS("", ""))
}

func answer(w http.ResponseWriter, r *http.Request) {
	// ECS names the action in a header, STS in the form body.
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		action := target[strings.LastIndex(target, ".")+1:]
		log.Printf("call %s", action)
		service := `{"status":"ACTIVE","desiredCount":2,"runningCount":2,"pendingCount":0,"taskDefinition":"api:7"}`
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch action {
		case "UpdateService":
			fmt.Fprintf(w, `{"service":%s}`, service)
		case "DescribeServices":
			fmt.Fprintf(w, `{"services":[%s]}`, service)
		default:
			http.Error(w, `{"__type":"InvalidAction"}`, http.StatusBadRequest)
		}
		return
	}

	action := r.FormValue("Action")
	w.Header().Set("Content-Type", "text/xml")
	switch action {
	case "AssumeRole":
		role := path.Base(r.FormValue("RoleArn"))
		log.Printf("call AssumeRole %s", path.Base(role))
		fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>`+
			`<AssumedRoleUser><AssumedRoleId>FAKE:demo</AssumedRoleId><Arn>arn:aws:sts::%s:assumed-role/%s/demo</Arn></AssumedRoleUser>`+
			`<Credentials><AccessKeyId>fake-short-lived</AccessKeyId><SecretAccessKey>fake</SecretAccessKey><SessionToken>fake</SessionToken><Expiration>%s</Expiration></Credentials>`+
			`</AssumeRoleResult></AssumeRoleResponse>`, account, role, time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
	case "GetCallerIdentity":
		log.Print("call GetCallerIdentity")
		fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>`+
			`<Arn>arn:aws:sts::%s:assumed-role/awsgw-readonly/demo</Arn><UserId>FAKE:demo</UserId><Account>%s</Account>`+
			`</GetCallerIdentityResult></GetCallerIdentityResponse>`, account, account)
	default:
		log.Print("refused an action the demo does not use")
		http.Error(w, "unsupported", http.StatusBadRequest)
	}
}

func newCertificate(publicFile string, hosts ...string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("make key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agentgate demo, not AWS"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              hosts,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("make certificate: %w", err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(publicFile, public, 0o644); err != nil {
		return tls.Certificate{}, fmt.Errorf("write certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
