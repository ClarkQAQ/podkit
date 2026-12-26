// The counter lives in Redis, so replacing the API does not reset it.
package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func increment() (int, error) {
	conn, err := net.DialTimeout("tcp", "redis:6379", 3*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return 0, err
	}
	if _, err := fmt.Fprint(conn, "INCR visits\r\n"); err != nil {
		return 0, err
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(reply), ":"))
}

func main() {
	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		n, err := increment()
		if err != nil {
			log.Print(err)
			http.Error(w, "Redis unavailable", http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "Visits: %d\n", n)
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
