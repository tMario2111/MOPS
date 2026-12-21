package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Fatal("could not load .env file: ", err)
	}

	tel, err := setupTelemetry(context.Background())
	if err != nil {
		log.Printf("observability setup failed, continuing with stdout logging: %v", err)
	}
	defer tel.shutdown(context.Background())
	tel.installLogOutput()

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is not set. Make sure .env file exists and is populated.")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	db, err := openDatabase(dsn)
	if err != nil {
		log.Fatal("database connection failed: ", err)
	}
	defer db.Close()

	if err := createTables(ctx, db); err != nil {
		log.Fatal("database schema initialization failed: ", err)
	}

	if err := ensureBlockUniqueIndex(ctx, db); err != nil {
		log.Fatal("block index initialization failed: ", err)
	}

	if err := ensureGroupSchema(ctx, db); err != nil {
		log.Fatal("group schema initialization failed: ", err)
	}

	if err := ensureEmailDiscoverySchema(ctx, db); err != nil {
		log.Fatal("email discoverability initialization failed: ", err)
	}

	if err := ensureUserSearchIndex(ctx, db); err != nil {
		log.Fatal("user search index initialization failed: ", err)
	}

	log.Print("connected to database and initialized schema")

	state, err := openBadgerStore()
	if err != nil {
		log.Fatal("Badger initialization failed: ", err)
	}
	defer state.close()

	auth, err := newAuthHandler(db, state)
	if err != nil {
		log.Fatal("authentication initialization failed: ", err)
	}

	hub := newRealtimeHub()
	auth.hub = hub

	router := gin.New()
	router.Use(tel.middleware()...)
	router.Use(gin.Logger(), gin.Recovery())
	router.Use(corsMiddleware())
	router.POST("/api/auth/register/start", auth.registerStart)
	router.POST("/api/auth/register/verify", auth.registerVerify)
	router.POST("/api/auth/register/finish", auth.registerFinish)
	router.POST("/api/auth/login/start", auth.loginStart)
	router.POST("/api/auth/login/finish", auth.loginFinish)
	router.POST("/api/auth/login/totp", auth.loginTOTP)

	friendsHandler := newFriendsHandler(db)
	blocksHandler := newBlocksHandler(db)

	protected := router.Group("/api")
	protected.Use(requireSession(state))

	usersHandler := newUsersHandler(db)
	protected.GET("/users/search", usersHandler.search)
	protected.PUT("/users/me/discoverability", usersHandler.setDiscoverability)
	registerBlockRoutes(protected, blocksHandler)

	protected.GET("/auth/me", auth.currentUser)
	protected.POST("/auth/logout", auth.logout)
	protected.POST("/auth/logout-all", auth.logoutAll)
	protected.POST("/auth/totp/setup", auth.totpSetup)
	protected.POST("/auth/totp/enable", auth.totpEnable)
	protected.POST("/auth/totp/disable", auth.totpDisable)
	protected.GET("/auth/keys", auth.accountKeys)

	protected.POST("/friends/request", friendsHandler.sendRequest)
	protected.GET("/friends/requests", friendsHandler.listRequests)
	protected.PUT("/friends/requests/:id", friendsHandler.respondRequest)
	protected.GET("/friends", friendsHandler.getFriends)
	protected.DELETE("/friends/:id", friendsHandler.removeFriend)

	chatsHandler := newChatsHandler(db)
	chatsHandler.hub = hub
	protected.GET("/ws", serveRealtime(hub, state, clientOrigin()))
	protected.GET("/chats", chatsHandler.list)
	protected.POST("/chats/direct", chatsHandler.openDirect)
	protected.GET("/chats/:id/key", chatsHandler.getEpochKey)
	protected.GET("/chats/:id/messages", chatsHandler.listMessages)
	protected.POST("/chats/:id/messages", chatsHandler.sendMessage)
	protected.POST("/chats/:id/attachments", chatsHandler.uploadEncryptedImage)
	protected.GET("/chats/:id/attachments/:blobId", chatsHandler.downloadEncryptedAttachment)

	groupsHandler := newGroupsHandler(db, hub)
	registerGroupRoutes(protected, groupsHandler)

	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	log.Printf("HTTP server listening on %s", addr)
	if err := runHTTP(router, addr); err != nil {
		log.Fatal("HTTP server failed: ", err)
	}

}

// runHTTP serves the router and shuts it down gracefully on SIGINT/SIGTERM so
// that buffered telemetry can be flushed before the process exits.
func runHTTP(handler http.Handler, addr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveHTTP(ctx, &http.Server{Addr: addr, Handler: handler})
}

func serveHTTP(ctx context.Context, server *http.Server) error {
	serverErr := make(chan error, 1)
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	return nil
}

func registerBlockRoutes(router *gin.RouterGroup, handler *blocksHandler) {
	router.POST("/users/:id/block", handler.block)
	router.GET("/blocks", handler.list)
	router.DELETE("/blocks/:id", handler.unblock)
}

func registerGroupRoutes(router *gin.RouterGroup, handler *groupsHandler) {
	router.POST("/groups", handler.create)
	router.GET("/groups/:id", handler.get)
	router.PUT("/groups/:id/info", handler.updateInfo)
	router.POST("/groups/:id/members", handler.addMembers)
	router.DELETE("/groups/:id/members/:userId", handler.removeMember)
	router.POST("/groups/:id/leave", handler.leave)
	router.POST("/groups/:id/rotate", handler.rotate)
	router.GET("/groups/:id/key", handler.getEpochKey)
	router.GET("/groups/:id/messages", handler.listMessages)
	router.POST("/groups/:id/messages", handler.sendMessage)
}

func clientOrigin() string {
	if origin := os.Getenv("CLIENT_ORIGIN"); origin != "" {
		return origin
	}
	return "http://localhost:5173"
}

func corsMiddleware() gin.HandlerFunc {
	allowedOrigin := clientOrigin()

	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", allowedOrigin)
		c.Header("Vary", "Origin")
		c.Header("Access-Control-Allow-Headers", "Content-Type")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Credentials", "true")
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	}
}
