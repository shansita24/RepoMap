package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

var db *sql.DB

func getUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	q := "SELECT * FROM users WHERE id = " + id // SQLi
	db.Query(q)
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := "ping -c1 " + host
	exec.Command("sh", "-c", cmd) // command injection
}

func main() {
	http.HandleFunc("/users", getUser)
	http.HandleFunc("/ping", ping)
}
