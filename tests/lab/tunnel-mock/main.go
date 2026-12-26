// tunnel-mock runs the mock Mahan Tunnel server for the lab and for demos of
// the panel. It prints a device token. "POST /mock/{revoke,expire,renew}" on
// the control address changes what the server says.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"

	"github.com/ashayesteh86/MahanRouter/internal/tunnel/mocktunnel"
)

func main() {
	s := &mocktunnel.Server{}
	flag.StringVar(&s.Domain, "domain", "tunnel.test", "TUNNEL_DOMAIN")
	flag.StringVar(&s.Dir, "dir", ".", "directory for the CA and logs")
	flag.StringVar(&s.Frps, "frps", "bin/frps", "frps program")
	flag.StringVar(&s.APIAddr, "api", "127.0.0.1:8443", "Router API address")
	flag.StringVar(&s.FrpsAddr, "connect", "127.0.0.1:7443", "tunnel address")
	flag.StringVar(&s.HTTPAddr, "visitors", "127.0.0.1:8088", "address visitors use")
	observed := flag.String("observed", "", "address the server claims to see")
	ctl := flag.String("control", "127.0.0.1:8089", "control address")
	name := flag.String("device", "Office", "device name")
	flag.Parse()
	if err := s.Start(); err != nil {
		log.Fatal(err)
	}
	s.SetObserved(*observed)
	d, tok := s.NewDevice(*name)
	fmt.Println(tok)
	http.HandleFunc("POST /mock/{do}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("do") {
		case "revoke":
			s.Revoke(d)
		case "expire":
			s.SetExpired(true)
		case "renew":
			s.SetExpired(false)
		default:
			http.NotFound(w, r)
		}
	})
	log.Fatal(http.ListenAndServe(*ctl, nil))
}
