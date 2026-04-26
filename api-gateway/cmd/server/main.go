package main

import (
	"log"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/jadersonmarc/credvault/api-gateway/internal/handler"
	"github.com/jadersonmarc/credvault/api-gateway/internal/service"
	"github.com/jadersonmarc/credvault/api-gateway/pkg/cryptopb"
)

func main() {
	conn, err := grpc.NewClient("localhost:50051", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("failed to connect to crypto service: %v", err)
	}
	defer conn.Close()

	cryptoClient := cryptopb.NewCryptoServiceClient(conn)
	credSvc := service.NewCredentialService(cryptoClient)
	credHandler := handler.NewCredentialHandler(credSvc)

	r := gin.Default()

	v1 := r.Group("/v1")
	{
		v1.POST("/credentials", credHandler.Issue)
		v1.POST("/credentials/verify", credHandler.Verify)
		v1.POST("/dids", credHandler.CreateDID)
	}

	log.Fatal(r.Run(":8080"))
}
