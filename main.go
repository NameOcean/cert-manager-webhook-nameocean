// cert-manager-webhook-nameocean solves ACME DNS-01 challenges for cert-manager with NameOcean DNS:
// it adds the _acme-challenge TXT record through the NameOcean API and removes it afterwards.
package main

import (
	"os"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
)

// GroupName is the API group cert-manager calls the webhook under; the Helm chart sets it.
var GroupName = os.Getenv("GROUP_NAME")

func main() {
	if GroupName == "" {
		panic("GROUP_NAME must be specified")
	}
	cmd.RunWebhookServer(GroupName, &solver{})
}
