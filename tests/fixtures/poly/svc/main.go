package main

import (
	"net/http"
	"os/exec"
)

type User struct {
	Name string
}

func (u *User) Greet() string {
	return "hi " + u.Name
}

func GetUser(w http.ResponseWriter, r *http.Request) {
	exec.Command("echo", r.URL.Query().Get("id"))
	w.Write([]byte("ok"))
}

func main() {
	http.HandleFunc("/users", GetUser)
	http.ListenAndServe(":8080", nil)
}
