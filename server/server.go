package server

import (
	"log"
	"net/http"

	"github.com/master-wayne7/go-csrf/server/middleware"
)

func StartServer(hostName string, port string) error {
	host := hostName + ":" + port

	log.Println("Starting server on " + host)

	handler := middleware.NewHandler()

	http.Handle("/", handler)
	return http.ListenAndServe(host, nil)
}
