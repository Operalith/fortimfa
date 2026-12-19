// Command radius-smoke sends one PAP Access-Request for local protocol
// verification. Credentials are read from environment variables so they do
// not appear in process arguments.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"
)

func main() {
	address := flag.String("addr", "127.0.0.1:1812", "RADIUS server address")
	username := flag.String("username", "", "test username")
	expected := flag.String("expect", "Access-Accept", "expected response code")
	flag.Parse()
	secret := os.Getenv("RADIUS_SHARED_SECRET")
	password := os.Getenv("RADIUS_TEST_PASSWORD")
	if *username == "" || secret == "" || password == "" {
		log.Fatal("username, RADIUS_SHARED_SECRET, and RADIUS_TEST_PASSWORD are required")
	}
	packet := radius.New(radius.CodeAccessRequest, []byte(secret))
	if err := rfc2865.UserName_SetString(packet, *username); err != nil {
		log.Fatal(err)
	}
	if err := rfc2865.UserPassword_SetString(packet, password); err != nil {
		log.Fatal(err)
	}
	if err := rfc2869.MessageAuthenticator_Set(packet, make([]byte, md5.Size)); err != nil {
		log.Fatal(err)
	}
	wire, err := packet.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	mac := hmac.New(md5.New, packet.Secret)
	mac.Write(wire)
	if err := rfc2869.MessageAuthenticator_Set(packet, mac.Sum(nil)); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := radius.Exchange(ctx, packet, *address)
	if err != nil {
		log.Fatal(err)
	}
	actual := response.Code.String()
	fmt.Println(actual)
	if actual != *expected {
		os.Exit(1)
	}
}
