package main

import "testing"

func TestMeasure(t *testing.T) {
	jobs := []workload{{Name: "shell", Script: "echo hello", Want: "hello"}}
	run := func(script string) (string, error) {
		if script == "cat /etc/alpine-release" {
			return "3.24.4", nil
		}
		return "hello", nil
	}
	values := map[string]any{}
	if err := measure(jobs, values, run); err != nil || values["shell"] == nil {
		t.Fatal(err, values)
	}
	jobs[0].Want = "other"
	if err := measure(jobs, values, run); err == nil {
		t.Fatal("missing output verification")
	}
}
