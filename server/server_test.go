package main

import (
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRegisterBlockRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	registerBlockRoutes(router.Group("/api"), newBlocksHandler(nil))

	want := map[string]bool{
		"POST /api/users/:id/block": false,
		"GET /api/blocks":           false,
		"DELETE /api/blocks/:id":    false,
	}
	for _, route := range router.Routes() {
		key := route.Method + " " + route.Path
		if _, exists := want[key]; exists {
			want[key] = true
		}
	}
	for route, registered := range want {
		if !registered {
			t.Errorf("route %q was not registered", route)
		}
	}
}
