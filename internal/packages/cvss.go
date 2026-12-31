package packages

import (
	"math"
	"strings"
)

// cvss3 turns a CVSS 3.0 or 3.1 vector, like CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,
// into a severity, with the formula of https://www.first.org/cvss/v3.1/specification-document.
// It is unknown if the vector is incomplete.
func cvss3(vector string) Severity {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || !strings.HasPrefix(parts[0], "CVSS:3") {
		return Unknown
	}
	v := map[string]string{}
	for _, p := range parts[1:] {
		if key, value, ok := strings.Cut(p, ":"); ok {
			v[key] = value
		}
	}
	changed := v["S"] == "C"
	weights := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"PR": {"N": 0.85, "L": 0.62, "H": 0.27},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	if changed {
		weights["PR"]["L"], weights["PR"]["H"] = 0.68, 0.5
	}
	w := map[string]float64{}
	for key, values := range weights {
		value, ok := values[v[key]]
		if !ok {
			return Unknown
		}
		w[key] = value
	}
	if v["S"] != "U" && !changed {
		return Unknown
	}
	base := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	impact := 6.42 * base
	if changed {
		impact = 7.52*(base-0.029) - 3.25*math.Pow(base-0.02, 15)
	}
	exploitability := 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]
	score := 0.0
	switch {
	case impact <= 0:
	case changed:
		score = roundUp(min(1.08*(impact+exploitability), 10))
	default:
		score = roundUp(min(impact+exploitability, 10))
	}
	switch {
	case score >= 9:
		return Critical
	case score >= 7:
		return High
	case score >= 4:
		return Medium
	case score > 0:
		return Low
	}
	return Unknown
}

// roundUp is the rounding of CVSS 3.1: up to one decimal, without errors of floating point.
func roundUp(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}
