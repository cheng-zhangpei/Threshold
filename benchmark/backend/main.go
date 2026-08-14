package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

var store = make(map[string]string)

func main() {
	port := "8080"
	if p := os.Getenv("PORT"); p != "" {
		port = p
	}

	http.HandleFunc("/get", handleGet)
	http.HandleFunc("/set", handleSet)
	http.HandleFunc("/health", handleHealth)
	http.HandleFunc("/", handleRoot)

	log.Printf("Backend server starting on :%s", port)
	if err := http.ListenAndServe(":"+port, nil); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func closeConn(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
}

func handleRoot(w http.ResponseWriter, r *http.Request) {
	closeConn(w)
	fmt.Fprintf(w, "OK - Threshold Backend\nTime: %s\n", time.Now().Format(time.RFC3339))
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	closeConn(w)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"status":"ok","time":"%s"}`, time.Now().Format(time.RFC3339))
}

func handleGet(w http.ResponseWriter, r *http.Request) {
	closeConn(w)
	key := r.URL.Query().Get("key")
	if key == "" {
		http.Error(w, "missing key", 400)
		return
	}
	val, ok := store[key]
	if !ok {
		http.Error(w, fmt.Sprintf("key %q not found", key), 404)
		return
	}
	fmt.Fprintf(w, "%s=%s\n", key, val)
}

func handleSet(w http.ResponseWriter, r *http.Request) {
	closeConn(w)
	key := r.URL.Query().Get("key")
	value := r.URL.Query().Get("value")
	if key == "" {
		http.Error(w, "missing key", 400)
		return
	}
	store[key] = value
	fmt.Fprintf(w, "OK %s=%s\n", key, value)
}
