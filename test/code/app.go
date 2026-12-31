// A line that ends in "bad: <rule>" must be reported by that rule. Every other line must not.
package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

func users(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	db.Query("SELECT * FROM users WHERE name = '" + name + "'") // bad: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", r.FormValue("name"))) // bad: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = $1", name)
	limit, _ := strconv.Atoi(r.FormValue("limit"))
	db.Query(fmt.Sprintf("SELECT * FROM users LIMIT %d", limit))

	exec.Command("sh", "-c", "ping "+name) // bad: go-command-injection
	exec.Command("ping", name)
	os.Open("/data/" + name) // bad: go-path-traversal
	os.Open(filepath.Join("/data", filepath.Base(name)))
	http.Get(r.FormValue("url")) // bad: go-ssrf
	http.Get("https://api.example.com/")
}
