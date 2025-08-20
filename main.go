package main

import (
	"log"

	"github.com/master-wayne7/go-csrf/db"
	"github.com/master-wayne7/go-csrf/server"
	"github.com/master-wayne7/go-csrf/server/middleware/myJwt"
)

var (
	host = "localhost"
	port = "8080"
)

func main() {
	db.InitDB()
	jwtErr := myJwt.InitJwt()
	if jwtErr != nil {
		log.Fatal("Error initializing JWT: ", jwtErr)
	}

	serverErr := server.StartServer(host, port)
	if serverErr != nil {
		log.Fatal("Error starting server: ", serverErr)
	}
}
